import hashlib
import io
import json
import os
import pickle
import sqlite3
import struct
import tarfile
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from blake3 import blake3

from sgsc.common import canonical, contained, digest, load, now, write
from sgsc.engine import Engine, build_manifest, differences, evaluate
from sgsc.hashing import byte_diff, hash_file
from sgsc.inspectors import archive, dataset, dependencies, format_of, inspect, inspect_pickle, inspect_safetensors, secrets
from sgsc.signing import generate_key, revoke, sign, trust, verify_signature
from sgsc.store import Store


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    state = Store(tmp_path / "state")
    return root, state, Engine(state)


def future():
    return (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()


def artifact(root):
    file = root / "weights.bin"
    file.write_bytes(os.urandom(1025))
    write(root / ".aibom.json", {"defaults": {"license": "Apache-2.0", "source": "local:test:" + uuid.uuid4().hex, "build": {"tool": "pytest"}}})
    return file


def test_streaming_hash_vectors(tmp_path):
    data = os.urandom(700003)
    path = tmp_path / "data"
    path.write_bytes(data)
    result = hash_file(path, 65536)
    assert result["sha256"] == hashlib.sha256(data).hexdigest()
    assert result["blake3"] == blake3(data).hexdigest()
    assert result["size"] == len(data)
    assert [c["offset"] for c in result["chunks"]] == list(range(0, len(data), 65536))
    assert b"".join(data[c["offset"]:c["offset"]+c["size"]] for c in result["chunks"]) == data


def test_empty_hash(tmp_path):
    path = tmp_path / "empty"
    path.touch()
    result = hash_file(path)
    assert result["sha256"] == hashlib.sha256(b"").hexdigest()
    assert result["blake3"] == blake3(b"").hexdigest()
    assert result["chunks"] == []
    with pytest.raises(ValueError):
        hash_file(path, 0)


def test_byte_ranges_and_truncation(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"abcdefgh")
    b.write_bytes(b"abXXefgYextra")
    assert byte_diff(a, b)["ranges"] == [[2, 4], [7, 13]]
    assert byte_diff(a, b, 1)["truncated"]


@pytest.mark.parametrize("kind", ["json", "yaml"])
def test_canonical_serialization(tmp_path, kind):
    value = {"z": [1, 2], "a": {"nested": True}}
    path = tmp_path / ("manifest." + kind)
    write(path, value)
    assert canonical(load(path)) == canonical({"a": {"nested": True}, "z": [1, 2]})
    assert digest(load(path)) == digest(value)


@pytest.mark.parametrize("path", ["../escape", "/absolute", "C:/evil", "dir\\evil", ""])
def test_portable_path_guard(tmp_path, path):
    with pytest.raises(ValueError):
        contained(tmp_path, path)


def test_secret_across_chunk_boundary_redacted(tmp_path):
    path = tmp_path / "config.txt"
    credential = b"AKIA" + b"Z" * 16
    path.write_bytes(b"x" * 65530 + b" " + credential + b" ")
    findings = secrets(path)
    assert len(findings) == 1
    assert findings[0]["offset"] == 65531
    assert credential.decode() not in json.dumps(findings)


def test_pickle_inspection_never_executes(tmp_path):
    marker = tmp_path / "executed"
    class Dangerous:
        def __reduce__(self):
            return (os.system, (f"echo unsafe > {marker}",))
    details, findings = inspect_pickle(pickle.dumps(Dangerous()))
    assert not marker.exists()
    assert details["globals"]
    assert any(f["opcode"] == "REDUCE" for f in findings)
    assert not inspect_pickle(pickle.dumps({"safe": [1, 2]}))[1]
    assert inspect_pickle(b"invalid")[1][0]["code"] == "malformed"


def tensors(path, shape=(2,), offsets=(0, 8), dtype="F32", data=None):
    payload = json.dumps({"weight": {"dtype": dtype, "shape": list(shape), "data_offsets": list(offsets)}}).encode()
    path.write_bytes(struct.pack("<Q", len(payload)) + payload + (struct.pack("<ff", 1.0, 2.0) if data is None else data))


def test_safetensors_magic_and_validation(tmp_path):
    path = tmp_path / "misleading.bin"
    tensors(path)
    assert format_of(path) == "safetensors"
    assert inspect_safetensors(path)["weight"]["shape"] == [2]
    tensors(path, shape=(5,))
    with pytest.raises(ValueError):
        inspect_safetensors(path)
    assert inspect(path, "safetensors")[1][0]["code"] == "malformed"


@pytest.mark.parametrize("shape,offsets,dtype", [((-1,), (0, 8), "F32"), ((2,), (1, 9), "F32"), ((2,), (0, 8), "UNKNOWN")])
def test_invalid_tensor_metadata(tmp_path, shape, offsets, dtype):
    path = tmp_path / "weights.safetensors"
    tensors(path, shape, offsets, dtype)
    with pytest.raises(ValueError):
        inspect_safetensors(path)


@pytest.mark.parametrize("kind", ["csv", "jsonl", "parquet"])
def test_dataset_rows_schema_content(tmp_path, kind):
    rows = [{"id": uuid.uuid4().hex, "value": number} for number in range(23)]
    path = tmp_path / ("rows." + kind)
    if kind == "csv":
        import csv
        with path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=["id", "value"])
            writer.writeheader()
            writer.writerows(rows)
    elif kind == "jsonl":
        path.write_text("\n".join(json.dumps(row) for row in rows) + "\n")
    else:
        import pyarrow as pa
        import pyarrow.parquet as pq
        pq.write_table(pa.Table.from_pylist(rows), path)
    result, findings = dataset(path, kind)
    assert result["rows"] == 23
    assert not findings
    assert dataset(path, kind)[0] == result
    assert result["duplicate_rows"] == 0


def test_dataset_malformed_duplicates_and_shift(tmp_path):
    path = tmp_path / "rows.jsonl"
    path.write_text('{"x":1}\n' * 100 + '{"x":1000}\n' * 100 + '{"other":null}\ninvalid\n')
    data, findings = dataset(path, "jsonl")
    assert data["duplicate_rows"] == 198
    assert {f["code"] for f in findings} >= {"dataset_schema", "dataset_duplicates", "dataset_shift", "dataset_malformed"}


def test_archive_traversal_and_nested_executable(tmp_path):
    path = tmp_path / "archive.bin"
    with zipfile.ZipFile(path, "w") as container:
        container.writestr("../outside", b"payload")
        container.writestr("script.sh", b"#!/bin/sh\necho ok\n")
        container.writestr("nested.zip", b"PK\x03\x04")
    assert format_of(path) == "zip"
    entries, findings = archive(path)
    assert entries[0]["sha256"] == hashlib.sha256(b"payload").hexdigest()
    assert {f["code"] for f in findings} >= {"archive_escape", "executable", "nested_archive"}
    assert not (tmp_path / "outside").exists()


def test_tar_link_is_not_extracted(tmp_path):
    path = tmp_path / "artifact.tar"
    with tarfile.open(path, "w") as container:
        member = tarfile.TarInfo("link")
        member.type, member.linkname = tarfile.SYMTYPE, "../../escape"
        container.addfile(member)
    _, findings = archive(path)
    assert findings[0]["code"] == "archive_link"


def test_dependency_pins_and_hash_mismatch(workspace):
    root, store, engine = workspace
    path = root / "requirements.txt"
    path.write_text("package>=1\n")
    assert dependencies(path)[1][0]["code"] == "dependency_pin"
    wheel = root / "package-1.2.3-py3-none-any.whl"
    wheel.write_bytes(os.urandom(32))
    path.write_text("package==1.2.3 --hash=sha256:" + "0" * 64 + "\n")
    result = engine.scan(root)
    assert any(t["rule"] == "dependency_hash" and not t["passed"] for t in result["traces"])
    path.write_text("package==1.2.3 --hash=sha256:" + hash_file(wheel)["sha256"] + "\n")
    assert engine.scan(root)["status"] == "passed"


@pytest.mark.parametrize("algorithm", ["ed25519", "rsa"])
def test_sign_verify_revocation_and_tamper(workspace, algorithm):
    root, store, engine = workspace
    artifact(root)
    key = generate_key(store, algorithm)
    manifest = build_manifest(root)
    bundle = engine.sign_manifest(manifest, key["private_key"])
    assert verify_signature(store, manifest, bundle) == key["fingerprint"]
    manifest["content_id"] = "changed"
    with pytest.raises(ValueError):
        verify_signature(store, manifest, bundle)
    revoke(store, key["fingerprint"])
    with pytest.raises(ValueError, match="revoked"):
        verify_signature(store, build_manifest(root), bundle)
    with pytest.raises(ValueError, match="Revoked"):
        trust(store, key["public_key"])


def test_unknown_and_expired_keys(workspace):
    root, store, engine = workspace
    key = generate_key(store)
    bundle = sign({"data": uuid.uuid4().hex}, key["private_key"])
    with pytest.raises(ValueError, match="untrusted"):
        verify_signature(Store(root.parent / "other-state"), {"data": "x"}, bundle)
    with store.connect() as db:
        db.execute("UPDATE trust SET expires=?", ("2000-01-01T00:00:00+00:00",))
    with pytest.raises(ValueError, match="expired"):
        verify_signature(store, {}, bundle)


def test_end_to_end_byte_tamper_chunks_and_attestation(workspace):
    root, store, engine = workspace
    path = artifact(root)
    key = generate_key(store)
    baseline = engine.scan(root, chunk_size=128)["manifest"]
    bundle = engine.sign_manifest(baseline, key["private_key"])
    passed = engine.scan(root, "release", baseline=baseline, bundle=bundle, deterministic=True)
    assert passed["status"] == "passed"
    attestation = engine.attestation(passed, key["private_key"])
    assert verify_signature(store, attestation["payload"], attestation["signature"]) == key["fingerprint"]
    with path.open("r+b") as stream:
        stream.seek(300)
        original = stream.read(1)
        stream.seek(300)
        stream.write(bytes([original[0] ^ 255]))
    blocked = engine.scan(root, "release", baseline=baseline, bundle=bundle)
    assert blocked["status"] == "blocked"
    change = next(c for c in blocked["changes"] if c["path"] == path.name)
    assert [c["index"] for c in change["chunks"]] == [2]
    assert change["chunks"][0]["offset"] == 256
    assert store.run(blocked["id"])["status"] == "blocked"
    assert store.audit_valid()


def test_config_drift_and_formatting(workspace):
    root, store, engine = workspace
    path = root / "config.json"
    write(path, {"learning_rate": .01, "layers": 12})
    baseline = build_manifest(root)
    path.write_text('{"layers":12,"learning_rate":0.01}')
    change = differences(baseline, build_manifest(root))[0]
    assert not change["semantic_config_changed"]
    write(path, {"learning_rate": .02, "layers": 12})
    change = differences(baseline, build_manifest(root))[0]
    assert change["config_fields"] == ["learning_rate"]
    assert change["semantic_config_changed"]


def test_added_missing_files(workspace):
    root, store, engine = workspace
    path = artifact(root)
    baseline = build_manifest(root)
    path.unlink()
    (root / "unexpected.bin").write_bytes(os.urandom(16))
    assert {c["kind"] for c in differences(baseline, build_manifest(root))} == {"missing", "added"}


def test_unique_runs_duplicates_near_and_lineage(workspace):
    root, store, engine = workspace
    original = root / "base.bin"
    data = os.urandom(512)
    original.write_bytes(data)
    (root / "duplicate.bin").write_bytes(data)
    (root / "adapter.bin").write_bytes(data[:384] + os.urandom(128))
    parent = hash_file(original)["sha256"]
    write(root / ".aibom.json", {"artifacts": {"adapter.bin": {"parents": [parent]}}})
    first, second = engine.scan(root, chunk_size=128), engine.scan(root, chunk_size=128)
    assert first["id"] != second["id"]
    assert first["manifest"] == second["manifest"]
    assert len(first["manifest"]["duplicates"]) == 1
    assert first["manifest"]["near_duplicates"]
    assert store.lineage()[0]["parent"] == parent
    assert store.lineage(store.lineage()[0]["child"])
    with store.connect() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 3
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_audit_integrity_and_explicit_repair(workspace):
    root, store, engine = workspace
    artifact(root)
    engine.scan(root)
    original = store.log.read_bytes()
    store.log.write_bytes(original.replace(b'"scan"', b'"evil"'))
    assert not store.audit_valid()
    with pytest.raises(ValueError, match="Audit integrity"):
        engine.scan(root)
    store.mutate("audit_repair", {}, repair=True)
    assert store.audit_valid()
    with store.connect() as db:
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("DELETE FROM audit")


def test_concurrent_runs_have_consistent_audit(workspace):
    root, store, engine = workspace
    artifact(root)
    def run(_):
        return Engine(Store(store.directory)).scan(root)["id"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        identifiers = list(pool.map(run, range(8)))
    assert len(set(identifiers)) == 8
    assert len(store.runs()) == 8
    assert store.audit_valid()


def test_waiver_expiry_and_digest_binding(workspace):
    root, store, engine = workspace
    path = root / "script.py"
    path.write_text("print(42)\n")
    initial = engine.scan(root)
    assert initial["status"] == "blocked"
    sha = initial["artifacts"][0]["sha256"]
    waiver = store.add_waiver(sha, "executable", "local-reviewer", "Reviewed local entry point", future())
    assert engine.scan(root)["status"] == "passed"
    path.write_text("print(43)\n")
    assert engine.scan(root)["status"] == "blocked"
    path.write_text("print(42)\n")
    with store.connect() as db:
        db.execute("UPDATE waivers SET expires=? WHERE id=?", ("2000-01-01T00:00:00Z", waiver["id"]))
    assert engine.scan(root)["status"] == "blocked"
    with pytest.raises(ValueError):
        store.add_waiver(sha, "executable", "a", "b", "2000-01-01T00:00:00Z")


def test_policy_trace_and_stage_requirements(workspace):
    root, store, engine = workspace
    artifact(root)
    custom = {"rules": [{"id": "tiny", "field": "size", "op": "max", "value": 1}]}
    result = engine.scan(root, policy=custom)
    assert result["status"] == "blocked"
    assert all("reason" in t and "rule" in t for t in result["traces"])
    assert engine.scan(root, "release")["status"] == "blocked"
    assert engine.scan(root, "train")["status"] == "passed"
    with pytest.raises(ValueError):
        engine.scan(root, policy={"rules": [{"id": "x", "field": "size", "op": "exec"}]})


def test_promotion_copies_verified_bytes_and_blocks_tamper(workspace):
    root, store, engine = workspace
    path = artifact(root)
    key = generate_key(store)
    baseline = build_manifest(root)
    bundle = engine.sign_manifest(baseline, key["private_key"])
    destination = root.parent / "release"
    assert engine.promote(root, destination, baseline, bundle)["status"] == "passed"
    assert (destination / path.name).read_bytes() == path.read_bytes()
    path.write_bytes(os.urandom(99))
    assert engine.promote(root, root.parent / "blocked-release", baseline, bundle)["status"] == "blocked"
    assert not (root.parent / "blocked-release").exists()


def test_state_cannot_be_scanned(workspace):
    root, store, engine = workspace
    with pytest.raises(ValueError):
        engine.scan(root.parent)


def test_symlink_escape(workspace):
    root, store, engine = workspace
    outside = root.parent / "outside.bin"
    outside.write_bytes(os.urandom(20))
    link = root / "escape.bin"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("Windows account lacks symlink creation privilege")
    result = engine.scan(root)
    assert result["status"] == "blocked"
    assert result["artifacts"][0]["format"] == "symlink"
