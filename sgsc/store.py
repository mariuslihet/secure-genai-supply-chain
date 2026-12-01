import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path

from .common import canonical, digest, now

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, time TEXT NOT NULL, root TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL, duration REAL NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS artifacts(run_id TEXT NOT NULL REFERENCES runs(id), path TEXT NOT NULL, digest TEXT NOT NULL, format TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(run_id,path));
CREATE INDEX IF NOT EXISTS artifact_digest ON artifacts(digest);
CREATE TABLE IF NOT EXISTS lineage(run_id TEXT NOT NULL REFERENCES runs(id), child TEXT NOT NULL, parent TEXT NOT NULL, PRIMARY KEY(run_id,child,parent));
CREATE TABLE IF NOT EXISTS waivers(id TEXT PRIMARY KEY, digest TEXT NOT NULL, rule TEXT NOT NULL, approver TEXT NOT NULL, justification TEXT NOT NULL, expires TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trust(fingerprint TEXT PRIMARY KEY, public_pem TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, expires TEXT, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(sequence INTEGER PRIMARY KEY, payload TEXT NOT NULL, hash TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS test_runs(id TEXT PRIMARY KEY, created TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ai_responses(id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), created TEXT NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS finding_reviews(fingerprint TEXT PRIMARY KEY, root_digest TEXT NOT NULL, payload TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS finding_review_root ON finding_reviews(root_digest);
CREATE INDEX IF NOT EXISTS ai_run ON ai_responses(run_id,created);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_test_run ON test_runs(status) WHERE status='running';
CREATE TRIGGER IF NOT EXISTS immutable_audit_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit records are append only'); END;
CREATE TRIGGER IF NOT EXISTS immutable_audit_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit records are append only'); END;
PRAGMA user_version=4;
"""


class Store:
    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "state.sqlite3"
        self.log = self.directory / "audit.jsonl"
        self.mutex = threading.RLock()
        with self.connect() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > 4:
                raise ValueError("Database schema is newer than this application")
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    @contextmanager
    def locked(self):
        with self.mutex:
            with open(self.directory / "write.lock", "a+b") as lock:
                if lock.tell() == 0:
                    lock.write(b"0")
                    lock.flush()
                lock.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    lock.seek(0)
                    if os.name == "nt":
                        msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(lock, fcntl.LOCK_UN)

    def _audit_valid(self, db, check_file=True):
        previous, lines = "0" * 64, []
        for index, row in enumerate(db.execute("SELECT * FROM audit ORDER BY sequence"), 1):
            payload = json.loads(row["payload"])
            if row["sequence"] != index or payload.get("previous") != previous or digest(payload) != row["hash"]:
                return False
            previous = row["hash"]
            lines.append(canonical({**payload, "hash": previous}) + b"\n")
        expected = b"".join(lines)
        return not check_file or (self.log.read_bytes() if self.log.exists() else b"") == expected

    def audit_valid(self):
        with self.locked(), self.connect() as db:
            return self._audit_valid(db)

    def _export_audit(self, db):
        temporary = self.directory / ("audit-" + uuid.uuid4().hex + ".tmp")
        with open(temporary, "wb") as stream:
            for row in db.execute("SELECT * FROM audit ORDER BY sequence"):
                stream.write(canonical({**json.loads(row["payload"]), "hash": row["hash"]}) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.log)

    def mutate(self, event, data, operation=None, repair=False):
        with self.locked(), self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if not self._audit_valid(db, check_file=not repair):
                raise ValueError("Audit integrity failure. Inspect state before explicit audit-repair.")
            if operation:
                operation(db)
            last = db.execute("SELECT sequence,hash FROM audit ORDER BY sequence DESC LIMIT 1").fetchone()
            payload = {"sequence": last["sequence"] + 1 if last else 1, "time": now(), "event": event,
                       "data": data, "previous": last["hash"] if last else "0" * 64}
            db.execute("INSERT INTO audit VALUES (?,?,?)", (payload["sequence"], canonical(payload).decode(), digest(payload)))
            db.commit()
            if repair:
                self._export_audit(db)
            else:
                with open(self.log, "ab") as stream:
                    stream.write(canonical({**payload, "hash": digest(payload)}) + b"\n")
                    stream.flush()
                    os.fsync(stream.fileno())

    def save_run(self, payload):
        def operation(db):
            db.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?)", (payload["id"], payload["time"], payload["root"], payload["kind"], payload["status"], payload["duration"], canonical(payload).decode()))
            for artifact in payload.get("artifacts", []):
                db.execute("INSERT INTO artifacts VALUES (?,?,?,?,?)", (payload["id"], artifact["path"], artifact["sha256"], artifact["format"], canonical(artifact).decode()))
                for parent in artifact.get("parents", []):
                    db.execute("INSERT INTO lineage VALUES (?,?,?)", (payload["id"], artifact["sha256"], parent))
        self.mutate(payload["kind"], {"run": payload["id"], "status": payload["status"]}, operation)

    def runs(self):
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT id,time,root,kind,status,duration,COALESCE(json_extract(payload,'$.stage'),'ingest') AS stage FROM runs ORDER BY time DESC")]

    def run(self, identifier):
        with self.connect() as db:
            row = db.execute("SELECT payload FROM runs WHERE id=?", (identifier,)).fetchone()
        if row is None:
            raise ValueError("Run does not exist")
        return json.loads(row[0])

    def waivers(self):
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM waivers ORDER BY created DESC")]

    def audit_events(self, limit=50, offset=0):
        if not 1 <= limit <= 200 or offset < 0:
            raise ValueError("Audit pagination requires limit 1–200 and a nonnegative offset")
        with self.connect() as db:
            total = db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
            rows = db.execute("SELECT payload,hash FROM audit ORDER BY sequence DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        return {"total": total, "limit": limit, "offset": offset,
                "events": [{**json.loads(row["payload"]), "hash": row["hash"]} for row in rows]}

    def trusted_keys(self):
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT fingerprint,revoked,expires,created FROM trust ORDER BY created DESC")]

    def test_runs(self):
        with self.connect() as db:
            rows = db.execute("SELECT payload FROM test_runs ORDER BY created DESC").fetchall()
        return [{key: value for key, value in json.loads(row[0]).items() if key not in {"cases", "output"}} for row in rows]

    def test_run(self, identifier):
        with self.connect() as db:
            row = db.execute("SELECT payload FROM test_runs WHERE id=?", (identifier,)).fetchone()
        if row is None:
            raise ValueError("Test run does not exist")
        return json.loads(row[0])

    def add_waiver(self, artifact_digest, rule, approver, justification, expires):
        from .common import timestamp
        if timestamp(expires) <= timestamp(now()):
            raise ValueError("Waiver expiry must be in the future")
        if len(artifact_digest) != 64 or any(c not in "0123456789abcdef" for c in artifact_digest) or not all([rule.strip(), approver.strip(), justification.strip()]):
            raise ValueError("Waiver requires an exact SHA-256, rule, approver and justification")
        record = {"id": str(uuid.uuid4()), "digest": artifact_digest, "rule": rule, "approver": approver,
                  "justification": justification, "expires": expires, "created": now()}
        self.mutate("waiver", record, lambda db: db.execute("INSERT INTO waivers VALUES (?,?,?,?,?,?,?)", tuple(record.values())))
        return record

    def lineage(self, artifact_digest=None):
        with self.connect() as db:
            edges = [dict(row) for row in db.execute("SELECT DISTINCT child,parent FROM lineage")]
        if artifact_digest is None:
            return edges
        selected, pending, visited = [], [artifact_digest], set()
        while pending:
            child = pending.pop()
            if child in visited:
                continue
            visited.add(child)
            for edge in edges:
                if edge["child"] == child:
                    selected.append(edge)
                    pending.append(edge["parent"])
        return selected
