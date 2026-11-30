import hashlib
import os
import re
import shutil
import tempfile
import time
import uuid
from pathlib import Path

from .common import contained, digest, load, now, timestamp, write
from .hashing import hash_file
from .inspectors import format_of, inspect, issue
from .signing import sign, verify_signature

STAGES = ("ingest", "train", "package", "release")
FINDING_CODES = ("secret", "executable", "pickle_execution", "malformed", "inspection_limit", "archive_escape",
                 "archive_link", "archive_special", "archive_duplicate", "nested_archive", "path_escape", "symlink",
                 "dataset_malformed", "dataset_schema", "dataset_empty", "dataset_duplicates", "dataset_shift",
                 "dependency_pin", "dependency_hash", "empty_file", "lineage")
NONWAIVABLE = {"signature", "baseline", "inventory", "path_escape", "symlink", "archive_escape", "audit"}


def inventory(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Artifact root must be a directory")
    paths = []
    def failed(error):
        raise error
    for directory, folders, files in os.walk(root, followlinks=False, onerror=failed):
        folders.sort()
        files.sort()
        for name in list(folders):
            candidate = Path(directory) / name
            if candidate.is_symlink() or candidate.is_junction():
                paths.append(candidate)
                folders.remove(name)
            elif name == ".git":
                folders.remove(name)
        paths.extend(Path(directory) / name for name in files)
    return sorted(paths, key=lambda p: p.relative_to(root).as_posix())


def metadata(root):
    path = Path(root) / ".aibom.json"
    if not path.exists():
        return {"defaults": {}, "artifacts": {}}
    value = load(path)
    if not isinstance(value, dict) or not isinstance(value.get("defaults", {}), dict) or not isinstance(value.get("artifacts", {}), dict):
        raise ValueError(".aibom.json requires defaults and artifacts objects")
    for name in value.get("artifacts", {}):
        contained(root, name)
    return value


def validate_lineage(artifacts):
    graph = {a["sha256"]: a["parents"] for a in artifacts}
    visiting, complete = set(), set()
    def visit(node):
        if node in visiting:
            raise ValueError("Lineage contains a cycle")
        if node in complete:
            return
        visiting.add(node)
        for parent in graph.get(node, []):
            visit(parent)
        visiting.remove(node)
        complete.add(node)
    for node in graph:
        visit(node)


def build_manifest(root, chunk_size=1024 * 1024):
    root = Path(root).resolve(strict=True)
    meta, artifacts = metadata(root), []
    for path in inventory(root):
        relative = path.relative_to(root).as_posix()
        provenance = {**meta.get("defaults", {}), **meta.get("artifacts", {}).get(relative, {})}
        parents = provenance.get("parents", [])
        if not isinstance(parents, list) or any(not isinstance(p, str) or not re.fullmatch("[0-9a-f]{64}", p) for p in parents):
            raise ValueError("Parent references must be SHA-256 digests")
        artifact = {"path": relative, "parents": parents, "provenance": provenance}
        if path.is_symlink() or path.is_junction():
            target = os.readlink(path)
            code = "symlink" if path.resolve().is_relative_to(root) else "path_escape"
            artifact.update({"sha256": digest({"link": target}), "blake3": None, "size": 0, "chunks": [],
                             "format": "symlink", "details": {}, "findings": [issue(code, "Symlinks and junctions require removal from artifact inventory", target=target)]})
        else:
            contained(root, relative)
            stat = path.stat()
            hashes = hash_file(path, chunk_size)
            kind = format_of(path)
            details, findings = inspect(path, kind)
            # Never persist raw config values or credential matches.
            config = details.pop("config", None)
            if config is not None:
                details["config_fields"] = {str(k): digest(v) for k, v in config.items()} if isinstance(config, dict) else {"$": digest(config)}
            if hashes["size"] == 0:
                findings.append(issue("empty_file", "Artifact file is empty"))
            final = path.stat()
            if (stat.st_size, stat.st_mtime_ns, stat.st_ino) != (final.st_size, final.st_mtime_ns, final.st_ino):
                raise ValueError(f"File changed during inspection: {relative}")
            artifact.update({**hashes, "format": kind, "created": getattr(stat, "st_birthtime", stat.st_ctime),
                             "modified_ns": stat.st_mtime_ns, "details": details, "findings": findings})
        artifact["id"] = "sha256:" + artifact["sha256"]
        artifacts.append(artifact)
    current = [p.relative_to(root).as_posix() for p in inventory(root)]
    if current != [a["path"] for a in artifacts]:
        raise ValueError("Artifact inventory changed during scanning")
    # Validate hash-addressed local dependency distributions when a requirements lock supplies hashes.
    for artifact in artifacts:
        for distribution in artifact["details"].get("local_distributions", []):
            candidates = [a for a in artifacts if Path(a["path"]).name == distribution["filename"]]
            if any(a["sha256"] != distribution["sha256"] for a in candidates):
                artifact["findings"].append(issue("dependency_hash", "Local distribution differs from lockfile SHA-256", filename=distribution["filename"]))
        for requirement in artifact["details"].get("dependencies", []):
            if requirement["sha256"] and requirement["name"]:
                normalized = requirement["name"].lower().replace("-", "_")
                candidates = [a for a in artifacts if Path(a["path"]).name.lower().replace("-", "_").startswith(normalized + "_" + requirement["version"].lower().replace("-", "_") + "_") and a["path"].endswith(".whl")]
                if not candidates:
                    artifact["findings"].append(issue("dependency_hash", "Pinned dependency has no matching local wheel", package=requirement["name"]))
                elif any(a["sha256"] not in requirement["sha256"] for a in candidates):
                    artifact["findings"].append(issue("dependency_hash", "Local wheel does not match the lockfile hashes", package=requirement["name"]))
    validate_lineage(artifacts)
    groups = {}
    for artifact in artifacts:
        groups.setdefault(artifact["sha256"], []).append(artifact["path"])
    duplicates = [paths for paths in groups.values() if len(paths) > 1]
    # Shared chunks identify candidate near duplicates without loading entire files.
    inverted, near = {}, {}
    for index, artifact in enumerate(artifacts):
        for chunk_hash in {chunk["sha256"] for chunk in artifact["chunks"]}:
            for other in inverted.get(chunk_hash, []):
                near[(other, index)] = near.get((other, index), 0) + 1
            inverted.setdefault(chunk_hash, []).append(index)
    similarities = []
    for (a, b), shared in sorted(near.items()):
        left, right = artifacts[a], artifacts[b]
        score = shared / max(len(left["chunks"]), len(right["chunks"]), 1)
        if left["sha256"] != right["sha256"] and score >= 0.5:
            similarities.append({"left": left["path"], "right": right["path"], "shared_chunk_ratio": score})
    payload = {"version": 1, "artifacts": artifacts, "duplicates": duplicates, "near_duplicates": similarities}
    return {**payload, "content_id": digest(payload)}


def differences(baseline, current):
    expected = {a["path"]: a for a in baseline["artifacts"]}
    actual = {a["path"]: a for a in current["artifacts"]}
    changes = []
    for path in sorted(expected.keys() | actual.keys()):
        old, new = expected.get(path), actual.get(path)
        if old is None or new is None:
            changes.append({"path": path, "kind": "added" if old is None else "missing", "expected": old["sha256"] if old else None, "actual": new["sha256"] if new else None})
            continue
        if old["sha256"] != new["sha256"]:
            old_chunks = {c["index"]: c for c in old["chunks"]}
            new_chunks = {c["index"]: c for c in new["chunks"]}
            changed = [{"index": i, "offset": (old_chunks.get(i) or new_chunks[i])["offset"],
                        "size": max(old_chunks.get(i, {}).get("size", 0), new_chunks.get(i, {}).get("size", 0))}
                       for i in sorted(old_chunks.keys() | new_chunks.keys()) if old_chunks.get(i) != new_chunks.get(i)]
            old_fields, new_fields = old["details"].get("config_fields", {}), new["details"].get("config_fields", {})
            fields = [k for k in sorted(old_fields.keys() | new_fields.keys()) if old_fields.get(k) != new_fields.get(k)]
            changes.append({"path": path, "kind": "modified", "expected": old["sha256"], "actual": new["sha256"], "chunks": changed,
                            "config_fields": fields, "semantic_config_changed": old["details"].get("config_digest") != new["details"].get("config_digest")})
        if old.get("provenance") != new.get("provenance"):
            changes.append({"path": path, "kind": "metadata", "expected": old.get("provenance"), "actual": new.get("provenance")})
    return changes


def policy_rules(policy, stage):
    if stage not in STAGES:
        raise ValueError("Unknown pipeline stage")
    policy = {} if policy is None else policy
    if not isinstance(policy, dict) or not isinstance(policy.get("rules", []), list) or not isinstance(policy.get("stages", {}), dict):
        raise ValueError("Policy must contain a rules list and stages mapping")
    if set(policy) - {"rules", "stages"}:
        raise ValueError("Unknown policy fields")
    if set(policy.get("stages", {})) - set(STAGES) or any(not isinstance(rules, list) for rules in policy.get("stages", {}).values()):
        raise ValueError("Policy stage names and rule lists must be valid")
    rules = [{"id": code, "field": "findings", "op": "no_finding", "value": code, "severity": "error"} for code in FINDING_CODES]
    rules += [{"id": "size", "field": "size", "op": "max", "value": 100 * 1024 ** 3, "severity": "error"}]
    if stage in {"package", "release"}:
        rules.extend({"id": "provenance_" + field, "field": "provenance." + field, "op": "present", "value": True, "severity": "error"} for field in ("license", "source", "build"))
    extra = policy.get("rules", []) + policy.get("stages", {}).get(stage, [])
    for rule in extra:
        if not isinstance(rule, dict) or set(rule) - {"id", "field", "op", "value", "severity"} or not all(rule.get(k) for k in ("id", "field", "op")):
            raise ValueError("Policy rule requires id, field and op")
        if rule["op"] not in {"max", "min", "in", "equals", "present", "no_finding"} or rule.get("severity", "error") not in {"error", "warning"}:
            raise ValueError("Invalid policy operator or severity")
        if rule["id"] in NONWAIVABLE:
            raise ValueError("Policy cannot override integrity rules")
        rules = [r for r in rules if r["id"] != rule["id"]]
        rules.append({"severity": "error", **rule})
    return rules


def evaluate(manifest, policy, stage, waivers):
    rules, traces = policy_rules(policy, stage), []
    for artifact in manifest["artifacts"]:
        for rule in rules:
            value = artifact
            for part in rule["field"].split("."):
                value = value.get(part) if isinstance(value, dict) else None
            target, operation = rule.get("value"), rule["op"]
            if operation == "no_finding":
                failures = [f for f in artifact["findings"] if f["code"] == target]
                passed = not failures
                reason = "; ".join(f["reason"] for f in failures) if failures else "No matching findings"
                value = failures
            else:
                try:
                    passed = {"max": lambda: value <= target, "min": lambda: value >= target,
                              "equals": lambda: value == target, "in": lambda: value in target,
                              "present": lambda: value is not None and value != "" and value != {} and value != []}[operation]()
                except (TypeError, ValueError):
                    passed = False
                reason = "Rule satisfied" if passed else f"Expected {rule['field']} {operation} {target!r}"
            waiver = next((w for w in waivers if w["digest"] == artifact["sha256"] and w["rule"] == rule["id"] and timestamp(w["expires"]) > timestamp(now())), None)
            waived = bool(not passed and waiver and rule["id"] not in NONWAIVABLE)
            traces.append({"path": artifact["path"], "digest": artifact["sha256"], "rule": rule["id"], "severity": rule["severity"],
                           "input": value, "passed": bool(passed), "waived": waived, "waiver": waiver["id"] if waived else None,
                           "reason": reason})
    if not manifest["artifacts"]:
        traces.append({"path": ".", "rule": "inventory", "severity": "error", "passed": False, "waived": False, "reason": "Artifact directory is empty"})
    return traces


class Engine:
    def __init__(self, store):
        self.store = store

    def check_root(self, root):
        root = Path(root).resolve(strict=True)
        if self.store.directory.is_relative_to(root) or root.is_relative_to(self.store.directory):
            raise ValueError("Artifact root and state directory must be separate")
        return root

    def preview_policy(self, identifier, policy, stage=None):
        original = self.store.run(identifier)
        stage = stage or original["stage"]
        traces = evaluate(original["manifest"], policy, stage, self.store.waivers())
        result = {"source_run": identifier, "source_time": original["time"], "stage": stage,
                  "mode": "saved_inventory", "policy_digest": digest(policy), "traces": traces,
                  "status": "blocked" if any(not t["passed"] and not t["waived"] and t["severity"] == "error" for t in traces) else "passed"}
        self.store.mutate("policy_preview", {"source_run": identifier, "policy_digest": result["policy_digest"], "status": result["status"]})
        return result

    def scan(self, root, stage="ingest", policy=None, baseline=None, bundle=None, chunk_size=1024 * 1024, deterministic=False):
        started = time.perf_counter()
        root = self.check_root(root)
        if not self.store.audit_valid():
            raise ValueError("Audit integrity failure")
        if baseline:
            sizes = {a.get("chunk_size", chunk_size) for a in baseline["artifacts"] if a.get("format") != "symlink"}
            if len(sizes) > 1:
                raise ValueError("Baseline uses inconsistent chunk sizes")
            chunk_size = next(iter(sizes), chunk_size)
        manifest = build_manifest(root, chunk_size)
        traces = evaluate(manifest, policy, stage, self.store.waivers())
        changes, signature_key = [], None
        if baseline:
            valid, reason = False, "A detached signature bundle is required"
            try:
                if bundle:
                    signature_key = verify_signature(self.store, baseline, bundle)
                    valid, reason = True, "Trusted signature verified"
            except Exception as exc:
                reason = str(exc) or "Invalid signature"
            traces.append({"path": ".", "rule": "signature", "severity": "error", "passed": valid, "waived": False, "reason": reason})
            changes = differences(baseline, manifest)
            traces.append({"path": ".", "rule": "baseline", "severity": "error", "passed": not changes, "waived": False,
                           "reason": "Signed inventory matches" if not changes else "Artifact drift detected. Restore baseline files or review and re-sign.", "input": changes})
        elif stage in {"package", "release"}:
            traces.append({"path": ".", "rule": "signature", "severity": "error", "passed": False, "waived": False, "reason": "This stage requires a signed baseline"})
        if deterministic:
            repeated = build_manifest(root, chunk_size)
            traces.append({"path": ".", "rule": "determinism", "severity": "error", "passed": manifest == repeated, "waived": False,
                           "reason": "Repeated inventory and fingerprints must match"})
        status = "blocked" if any(not t["passed"] and not t["waived"] and t["severity"] == "error" for t in traces) else "passed"
        result = {"id": str(uuid.uuid4()), "time": now(), "root": str(root), "kind": "verify" if baseline else "scan",
                  "status": status, "stage": stage, "duration": time.perf_counter() - started,
                  "manifest": manifest, "artifacts": manifest["artifacts"], "traces": traces, "changes": changes,
                  "key_fingerprint": signature_key, "policy_digest": digest(policy or {})}
        self.store.save_run(result)
        return result

    def sign_manifest(self, manifest, private_key):
        bundle = sign(manifest, private_key)
        verify_signature(self.store, manifest, bundle)
        self.store.mutate("manifest_sign", {"payload": digest(manifest), "fingerprint": bundle["fingerprint"]})
        return bundle

    def attestation(self, result, private_key):
        payload = {"version": 1, "time": now(), "run": result["id"], "status": result["status"],
                   "stage": result["stage"], "manifest_sha256": digest(result["manifest"]), "policy_sha256": result["policy_digest"],
                   "signing_key": result["key_fingerprint"], "artifacts": [{"path": a["path"], "sha256": a["sha256"], "blake3": a["blake3"]} for a in result["artifacts"]],
                   "traces": result["traces"]}
        bundle = sign(payload, private_key)
        verify_signature(self.store, payload, bundle)
        self.store.mutate("attestation", {"run": result["id"], "payload": digest(payload)})
        return {"payload": payload, "signature": bundle}

    def promote(self, root, destination, baseline, bundle, policy=None):
        destination = Path(destination).resolve()
        root = self.check_root(root)
        if destination.exists() or destination.is_relative_to(root) or destination.is_relative_to(self.store.directory):
            raise ValueError("Promotion destination must be a new directory outside artifacts and state")
        result = self.scan(root, "release", policy, baseline, bundle)
        if result["status"] != "passed":
            return result
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="sgsc-promote-", dir=destination.parent) as temporary:
            staging = Path(temporary) / "artifacts"
            staging.mkdir()
            for artifact in baseline["artifacts"]:
                source = contained(root, artifact["path"])
                if source.is_symlink():
                    raise ValueError("Symlink cannot be promoted")
                target = contained(staging, artifact["path"])
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
                if hash_file(target, artifact["chunk_size"])["sha256"] != artifact["sha256"]:
                    raise ValueError("Artifact changed during promotion")
            verified = self.scan(staging, "release", policy, baseline, bundle)
            if verified["status"] != "passed":
                raise ValueError("Staged package verification failed")
            os.rename(staging, destination)
        self.store.mutate("promote", {"destination": str(destination), "manifest": digest(baseline)})
        return result
