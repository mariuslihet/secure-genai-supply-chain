import json
import os
import pickle
import socket
import struct
import subprocess
import sys
import uuid
import zipfile
from pathlib import Path

import pytest

from sgsc.common import digest, write
from sgsc.engine import Engine, build_manifest
from sgsc.hashing import hash_file
from sgsc.inspectors import archive, dataset, inspect, inspect_safetensors
from sgsc.signing import generate_key, secure_permissions, sign
from sgsc.store import Store


def test_windows_junction_escape_is_blocked(tmp_path):
    if os.name != "nt":
        pytest.skip("Windows junction semantics")
    root, outside = tmp_path / "artifacts", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "private.bin").write_bytes(os.urandom(40))
    junction = root / "escape"
    result = subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    try:
        run = Engine(Store(tmp_path / "state")).scan(root)
        assert run["status"] == "blocked"
        assert len(run["artifacts"]) == 1
        assert run["artifacts"][0]["findings"][0]["code"] == "path_escape"
    finally:
        # Remove only the junction itself. Its target remains outside the artifact root.
        junction.rmdir()
    assert (outside / "private.bin").exists()


def test_csv_extra_and_missing_columns(tmp_path):
    path = tmp_path / "data.csv"
    path.write_text("id,value\na,1,extra\nb\n", encoding="utf-8")
    result, findings = dataset(path, "csv")
    assert result["rows"] == 2
    assert sum(f["code"] == "dataset_schema" for f in findings) >= 2


def test_pickle_member_in_torch_zip_is_inspected(tmp_path):
    path = tmp_path / "model.pt"
    with zipfile.ZipFile(path, "w") as container:
        container.writestr("model/data.pkl", b"cos\nsystem\n.")
    details, findings = inspect(path, "zip")
    assert any(f["code"] == "pickle_execution" and f["member"] == "model/data.pkl" for f in findings)


def test_archive_expansion_limit_blocks(tmp_path):
    path = tmp_path / "large.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as container:
        container.writestr("expanded.bin", b"0" * (33 * 1024 * 1024))
    assert any(f["code"] == "inspection_limit" for f in archive(path)[1])


def test_duplicate_tensor_keys_rejected(tmp_path):
    path = tmp_path / "model.safetensors"
    header = b'{"x":{},"x":{}}'
    path.write_bytes(struct.pack("<Q", len(header)) + header)
    with pytest.raises(ValueError, match="Duplicate"):
        inspect_safetensors(path)


def test_requirements_lock_and_poetry_local_hash(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / "requirements.lock").write_text("unbounded>=1\n")
    (root / "package-1.0-py3-none-any.whl").write_bytes(os.urandom(20))
    (root / "poetry.lock").write_text('[[package]]\nname = "package"\nversion = "1.0"\nfiles = [{file="package-1.0-py3-none-any.whl",hash="sha256:' + '0' * 64 + '"}]\n')
    run = Engine(Store(tmp_path / "state")).scan(root)
    assert run["status"] == "blocked"
    assert any(t["rule"] == "dependency_pin" and not t["passed"] for t in run["traces"])
    assert any(t["rule"] == "dependency_hash" and not t["passed"] for t in run["traces"])


def test_config_secrets_never_persist_raw_values(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    credential = "ghp_" + uuid.uuid4().hex
    write(root / "config.json", {"api_key": credential})
    store = Store(tmp_path / "state")
    result = Engine(store).scan(root)
    assert result["status"] == "blocked"
    assert credential not in json.dumps(result)
    assert credential.encode() not in store.path.read_bytes()
    assert credential.encode() not in store.log.read_bytes()


@pytest.mark.parametrize("policy", [{"stages": {"typo": []}}, {"stages": {"release": {}}}, {"rules": "wrong"}])
def test_invalid_policy_is_rejected(tmp_path, policy):
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / "weights.bin").write_bytes(os.urandom(32))
    with pytest.raises(ValueError):
        Engine(Store(tmp_path / "state")).scan(root, policy=policy)


def test_lineage_cycles_rejected(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    first, second = root / "a.bin", root / "b.bin"
    first.write_bytes(os.urandom(40))
    second.write_bytes(os.urandom(40))
    a, b = hash_file(first)["sha256"], hash_file(second)["sha256"]
    write(root / ".aibom.json", {"artifacts": {"a.bin": {"parents": [b]}, "b.bin": {"parents": [a]}}})
    with pytest.raises(ValueError, match="cycle"):
        build_manifest(root)


def test_scanner_operates_without_network(tmp_path, monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("External network access attempted")
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / "data.jsonl").write_text(json.dumps({"id": uuid.uuid4().hex, "x": 1}) + "\n")
    assert Engine(Store(tmp_path / "state")).scan(root, deterministic=True)["status"] == "passed"


def test_audit_mirror_is_appended_and_truncation_detected(tmp_path):
    store = Store(tmp_path / "state")
    store.mutate("first", {"id": uuid.uuid4().hex})
    first = store.log.read_bytes()
    store.mutate("second", {"id": uuid.uuid4().hex})
    assert store.log.read_bytes().startswith(first)
    store.log.write_bytes(first)
    assert not store.audit_valid()
    store.mutate("repair", {}, repair=True)
    assert store.audit_valid()


def test_demo_completes_and_cleans_up():
    result = subprocess.run([sys.executable, "scripts/demo.py", "--no-serve"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["runs"] == 4
    assert payload["tamper_gate"] == "blocked"
    assert payload["restored_gate"] == "passed"
    assert not Path(payload["workspace"]).exists()


def test_private_key_broad_permissions_are_rejected(tmp_path):
    store = Store(tmp_path / "state")
    key = generate_key(store)
    path = Path(key["private_key"])
    if os.name == "nt":
        result = subprocess.run(["icacls", str(path), "/grant", "*S-1-1-0:R"], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
    else:
        path.chmod(0o644)
    with pytest.raises(ValueError, match="ACL|owner-only"):
        sign({"test": uuid.uuid4().hex}, path)
