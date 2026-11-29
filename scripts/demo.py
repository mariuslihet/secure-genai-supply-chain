"""Generate real temporary artifacts, exercise the signed gate, and serve local history."""
import argparse
import json
import os
import random
import struct
import sys
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sgsc.common import write
from sgsc.engine import Engine
from sgsc.hashing import hash_file
from sgsc.signing import generate_key
from sgsc.store import Store
from sgsc.web import serve


def create_samples(root):
    import pyarrow as pa
    import pyarrow.parquet as pq
    root.mkdir(parents=True, exist_ok=True)
    weights = [random.SystemRandom().uniform(-1, 1) for _ in range(256)]
    tensor = {"embedding": {"dtype": "F32", "shape": [16, 16], "data_offsets": [0, 1024]}}
    header = json.dumps(tensor).encode()
    base = root / "base.safetensors"
    base.write_bytes(struct.pack("<Q", len(header)) + header + struct.pack("<256f", *weights))
    adapter = root / "adapter.safetensors"
    adapter_weights = [weight * .95 for weight in weights]
    adapter.write_bytes(struct.pack("<Q", len(header)) + header + struct.pack("<256f", *adapter_weights))
    rows = [{"id": uuid.uuid4().hex, "score": index / 64, "label": f"record-{index}"} for index in range(64)]
    (root / "training.jsonl").write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    pq.write_table(pa.Table.from_pylist(rows), root / "validation.parquet")
    write(root / "config.json", {"learning_rate": .001, "rank": 16, "epochs": 3})
    write(root / ".aibom.json", {"defaults": {"license": "CC0-1.0", "source": "local:generated:" + uuid.uuid4().hex,
           "build": {"generator": "scripts/demo.py", "purpose": "Temporary local verification demonstration"}},
           "artifacts": {adapter.name: {"parents": [hash_file(base)["sha256"]]}}})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-serve", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sgsc-demo-") as temporary:
        directory = Path(temporary)
        root = directory / "artifacts"
        create_samples(root)
        store = Store(directory / "state")
        engine = Engine(store)
        baseline = engine.scan(root, deterministic=True)["manifest"]
        key = generate_key(store)
        bundle = engine.sign_manifest(baseline, key["private_key"])
        write(directory / "baseline.json", baseline)
        write(directory / "baseline.sig.json", bundle)
        verified = engine.scan(root, "release", baseline=baseline, bundle=bundle)
        assert verified["status"] == "passed"
        write(directory / "attestation.json", engine.attestation(verified, key["private_key"]))
        config = root / "config.json"
        approved = config.read_bytes()
        write(config, {"learning_rate": .002, "rank": 16, "epochs": 3})
        tampered = engine.scan(root, "release", baseline=baseline, bundle=bundle)
        assert tampered["status"] == "blocked"
        config.write_bytes(approved)
        restored = engine.scan(root, "release", baseline=baseline, bundle=bundle)
        assert restored["status"] == "passed"
        assert store.audit_valid()
        print(json.dumps({"workspace": str(directory), "runs": len(store.runs()), "tamper_gate": tampered["status"], "restored_gate": restored["status"]}), flush=True)
        if not args.no_serve:
            serve(store, root, args.port, baseline=baseline, bundle=bundle)


if __name__ == "__main__":
    main()
