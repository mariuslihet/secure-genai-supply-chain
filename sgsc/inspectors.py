"""Bounded static inspection. Untrusted pickle and archive content is never executed."""
import csv
import hashlib
import io
import json
import math
import pickletools
import re
import sqlite3
import struct
import tarfile
import tempfile
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath

from .common import canonical, digest, load, normalize_row

MAX_HEADER = 16 * 1024 * 1024
MAX_INSPECT = 32 * 1024 * 1024
SECRET_PATTERNS = {
    "aws_access_key": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "private_key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github_token": re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    "assigned_secret": re.compile(rb"(?i)(?:api[_-]?key|password|secret|access[_-]?token)\s*[\"']?\s*[:=]\s*[\"'][^\"'\r\n]{12,}[\"']"),
}


def issue(code, reason, **details):
    return {"code": code, "reason": reason, **details}


def format_of(path):
    with open(path, "rb") as stream:
        header = stream.read(512)
    suffix = Path(path).suffix.lower()
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if header.startswith(b"PAR1"):
        return "parquet"
    if header.startswith((b"\x7fELF", b"MZ")):
        return "executable"
    if header.startswith(b"#!"):
        return "script"
    if len(header) > 262 and header[257:262] == b"ustar":
        return "tar"
    if header.startswith(b"\x1f\x8b"):
        return "tar" if tarfile.is_tarfile(path) else "gzip"
    if header.startswith(b"\x80") and len(header) > 1 and header[1] <= 5:
        return "pickle"
    if len(header) >= 9:
        length = struct.unpack("<Q", header[:8])[0]
        if 2 <= length <= MAX_HEADER and header[8:9] == b"{":
            return "safetensors"
    if suffix in {".pkl", ".pickle", ".pt", ".pth"}:
        return "pickle"
    if suffix == ".safetensors":
        return "safetensors"
    if suffix in {".csv", ".jsonl", ".ndjson", ".json", ".yaml", ".yml", ".toml", ".txt", ".lock", ".sh", ".ps1", ".py", ".bat", ".cmd"}:
        try:
            header.decode("utf-8-sig")
        except UnicodeDecodeError:
            return "binary"
        return {".ndjson": "jsonl", ".yml": "yaml", ".sh": "script", ".ps1": "script", ".py": "script", ".bat": "script", ".cmd": "script"}.get(suffix, suffix[1:])
    return "binary"


def secrets(path):
    found, seen, offset, overlap = [], set(), 0, b""
    with open(path, "rb") as stream:
        while data := stream.read(65536):
            block = overlap + data
            for name, pattern in SECRET_PATTERNS.items():
                for match in pattern.finditer(block):
                    position = offset - len(overlap) + match.start()
                    if (name, position) not in seen:
                        found.append(issue("secret", "Credential pattern detected. Remove and rotate the credential.", pattern=name, offset=position))
                        seen.add((name, position))
                        if len(found) >= 100:
                            return found
            offset += len(data)
            overlap = block[-4096:]
    return found


def inspect_pickle(data):
    findings, globals_found, operations = [], [], Counter()
    recent_strings = []
    try:
        for number, (opcode, arg, position) in enumerate(pickletools.genops(data), 1):
            operations[opcode.name] += 1
            if opcode.name in {"UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"}:
                recent_strings.append(str(arg))
                recent_strings = recent_strings[-2:]
            if opcode.name == "GLOBAL":
                globals_found.append(str(arg))
            if opcode.name == "STACK_GLOBAL":
                globals_found.append(" ".join(recent_strings) if len(recent_strings) == 2 else "<dynamic stack global>")
            if opcode.name in {"GLOBAL", "STACK_GLOBAL", "REDUCE", "BUILD", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID"}:
                findings.append(issue("pickle_execution", "Pickle contains object construction or callable references.", opcode=opcode.name, offset=position))
            if number > 1000000:
                findings.append(issue("inspection_limit", "Pickle opcode limit exceeded"))
                break
    except Exception as exc:
        findings.append(issue("malformed", "Invalid pickle stream", detail=str(exc)))
    return {"globals": globals_found, "opcodes": dict(operations)}, findings


def inspect_safetensors(path):
    sizes = {"BOOL": 1, "U8": 1, "I8": 1, "I16": 2, "U16": 2, "F16": 2, "BF16": 2,
             "I32": 4, "U32": 4, "F32": 4, "I64": 8, "U64": 8, "F64": 8,
             "F8_E4M3": 1, "F8_E5M2": 1, "F8_E8M0": 1}
    with open(path, "rb") as stream:
        raw = stream.read(8)
        if len(raw) != 8:
            raise ValueError("Truncated safetensors length")
        length = struct.unpack("<Q", raw)[0]
        if length > MAX_HEADER or length < 2:
            raise ValueError("Invalid safetensors header length")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("Duplicate tensor name")
                result[key] = value
            return result
        header = json.loads(stream.read(length), object_pairs_hook=unique)
    if not isinstance(header, dict):
        raise ValueError("Tensor header must be an object")
    intervals, tensors = [], {}
    for name, tensor in header.items():
        if name == "__metadata__":
            if not isinstance(tensor, dict) or not all(isinstance(x, str) for x in tensor.values()):
                raise ValueError("Invalid tensor metadata")
            continue
        dtype, shape, bounds = tensor["dtype"], tensor["shape"], tensor["data_offsets"]
        if dtype not in sizes or not isinstance(shape, list) or any(type(x) is not int or x < 0 for x in shape):
            raise ValueError("Unsupported dtype or invalid shape")
        if len(bounds) != 2 or any(type(x) is not int for x in bounds):
            raise ValueError("Invalid tensor offsets")
        start, end = bounds
        if start < 0 or end < start or end - start != math.prod(shape) * sizes[dtype]:
            raise ValueError("Tensor shape and byte length disagree")
        intervals.append((start, end))
        tensors[name] = tensor
    cursor = 0
    for start, end in sorted(intervals):
        if start != cursor:
            raise ValueError("Tensor offsets overlap or leave unaccounted bytes")
        cursor = end
    if cursor != Path(path).stat().st_size - 8 - length:
        raise ValueError("Tensor data length mismatch")
    return tensors


def _shape(value):
    if isinstance(value, dict):
        return {str(k): _shape(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return {"list": sorted({json.dumps(_shape(v), sort_keys=True) for v in value})}
    return type(value).__name__


def dataset(path, kind):
    findings, schemas, numeric = [], Counter(), {}
    content = hashlib.sha256()
    count, duplicate_count = 0, 0
    window, windows = [], []
    # Disk-backed row counts bound memory for large datasets.
    with tempfile.TemporaryDirectory(prefix="sgsc-rows-") as temporary:
        db = sqlite3.connect(str(Path(temporary) / "rows.db"))
        db.execute("CREATE TABLE rows (digest TEXT PRIMARY KEY, n INTEGER NOT NULL)")
        try:
            with open(path, "r", encoding="utf-8-sig", newline="") if kind != "parquet" else open(path, "rb") as stream:
                if kind == "csv":
                    reader = csv.DictReader(stream)
                    fields = reader.fieldnames
                    if not fields or len(set(fields)) != len(fields):
                        raise ValueError("CSV requires unique column headers")
                    iterator = reader
                elif kind == "jsonl":
                    def json_rows():
                        for line_number, line in enumerate(stream, 1):
                            try:
                                yield json.loads(line)
                            except Exception:
                                findings.append(issue("dataset_malformed", "Malformed JSONL record", row=line_number))
                    iterator = json_rows()
                else:
                    import pyarrow.parquet as pq
                    parquet = pq.ParquetFile(stream)
                    def parquet_rows():
                        for batch in parquet.iter_batches(batch_size=4096):
                            yield from batch.to_pylist()
                    iterator = parquet_rows()
                for row in iterator:
                    count += 1
                    malformed = not isinstance(row, dict) or (kind == "csv" and (None in row or any(v is None for v in row.values())))
                    row = normalize_row(row)
                    if malformed:
                        findings.append(issue("dataset_schema", "Record does not match the tabular schema", row=count))
                    schema = digest(_shape(row))
                    schemas[schema] += 1
                    payload = canonical(row)
                    fingerprint = hashlib.sha256(payload).hexdigest()
                    exists = db.execute("SELECT n FROM rows WHERE digest=?", (fingerprint,)).fetchone()
                    duplicate_count += int(exists is not None)
                    db.execute("INSERT INTO rows VALUES (?,1) ON CONFLICT(digest) DO UPDATE SET n=n+1", (fingerprint,))
                    content.update(len(payload).to_bytes(8, "big"))
                    content.update(payload)
                    values = []
                    for key, value in row.items() if isinstance(row, dict) else []:
                        try:
                            number = float(value)
                            if math.isfinite(number):
                                stats = numeric.setdefault(key, {"count": 0, "sum": 0.0, "min": number, "max": number})
                                stats["count"] += 1
                                stats["sum"] += number
                                stats["min"], stats["max"] = min(stats["min"], number), max(stats["max"], number)
                                values.append(number)
                        except (ValueError, TypeError):
                            pass
                    window.extend(values)
                    if count % 100 == 0 and window:
                        windows.append(sum(window) / len(window))
                        window = []
                    if len(findings) > 1000:
                        raise ValueError("Dataset exceeds malformed-record reporting limit")
            if window:
                windows.append(sum(window) / len(window))
        finally:
            db.close()
    if count == 0:
        findings.append(issue("dataset_empty", "Dataset has no valid records"))
    if len(schemas) > 1:
        findings.append(issue("dataset_schema", "Multiple row schemas detected", variants=len(schemas)))
    if count >= 10 and duplicate_count / count > 0.5:
        findings.append(issue("dataset_duplicates", "More than half of dataset rows repeat", duplicates=duplicate_count))
    if len(windows) >= 2 and any(abs(b - a) > max(abs(a), 1) * 5 for a, b in zip(windows, windows[1:])):
        findings.append(issue("dataset_shift", "Numeric window mean changed by more than five times the prior magnitude"))
    return {"rows": count, "duplicate_rows": duplicate_count, "schema_hash": digest(sorted(schemas)),
            "schemas": dict(schemas), "content_sha256": content.hexdigest(), "numeric": numeric,
            "window_means": windows}, findings


def archive(path):
    findings, entries, consumed = [], [], 0
    def check(name, stream, size, link=None):
        nonlocal consumed
        portable = PurePosixPath(name.replace("\\", "/"))
        if portable.is_absolute() or ".." in portable.parts or ":" in name:
            findings.append(issue("archive_escape", "Archive member escapes extraction root", member=name))
        if link is not None:
            findings.append(issue("archive_link", "Archive contains a symlink or hardlink", member=name, target=link))
        if size > MAX_INSPECT or consumed + size > MAX_INSPECT:
            findings.append(issue("inspection_limit", "Archive inspection byte budget exceeded", member=name))
            if stream:
                stream.close()
            return
        sha, first, total, overlap = hashlib.sha256(), b"", 0, b""
        pickle_data = bytearray() if Path(name).suffix.lower() in {".pkl", ".pickle"} else None
        if stream:
            with stream:
                while block := stream.read(65536):
                    total += len(block)
                    consumed += len(block)
                    if consumed > MAX_INSPECT:
                        raise ValueError("Archive expansion limit exceeded")
                    first = (first + block)[:512]
                    sha.update(block)
                    if pickle_data is not None:
                        pickle_data.extend(block)
                    if any(pattern.search(overlap + block) for pattern in SECRET_PATTERNS.values()):
                        findings.append(issue("secret", "Credential pattern in archive member", member=name))
                    overlap = block[-4096:]
        if pickle_data is not None:
            _, pickle_findings = inspect_pickle(bytes(pickle_data))
            findings.extend({**finding, "member": name} for finding in pickle_findings)
        entries.append({"path": name, "size": size, "sha256": sha.hexdigest(), "link": link})
        if first.startswith((b"PK\x03\x04", b"\x1f\x8b")) or Path(name).suffix.lower() in {".zip", ".tar", ".gz"}:
            findings.append(issue("nested_archive", "Nested archive requires separate inventory", member=name))
        if first.startswith((b"MZ", b"\x7fELF", b"#!")) or Path(name).suffix.lower() in {".py", ".sh", ".ps1", ".bat", ".cmd", ".exe"}:
            findings.append(issue("executable", "Executable content in archive", member=name))
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as container:
            for index, member in enumerate(container.infolist()):
                if index >= 10000:
                    raise ValueError("Archive member limit exceeded")
                if not member.is_dir():
                    link = "symlink" if (member.external_attr >> 16) & 0o170000 == 0o120000 else None
                    check(member.filename, container.open(member), member.file_size, link)
    else:
        with tarfile.open(path, "r|*") as container:
            for index, member in enumerate(container):
                if index >= 10000:
                    raise ValueError("Archive member limit exceeded")
                if member.isfile() or member.issym() or member.islnk():
                    check(member.name, container.extractfile(member) if member.isfile() else None,
                          member.size, member.linkname if member.issym() or member.islnk() else None)
                elif not member.isdir():
                    findings.append(issue("archive_special", "Archive contains a device or special member", member=member.name))
    names = [entry["path"] for entry in entries]
    if len(set(names)) != len(names):
        findings.append(issue("archive_duplicate", "Archive repeats a member path"))
    return entries, findings


def dependencies(path):
    text = Path(path).read_text(encoding="utf-8-sig").replace("\\\n", " ")
    findings, requirements = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r", "-e", "--", "-c")):
            findings.append(issue("dependency_pin", "External includes and editable dependencies require a flattened pinned lockfile"))
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?==([A-Za-z0-9_.+!-]+)(?:\s|;|$)", line)
        if not match or "*" in line:
            findings.append(issue("dependency_pin", "Dependency requires an exact version pin", requirement=line.split(";")[0]))
        hashes = re.findall(r"--hash=sha256:([a-fA-F0-9]{64})", line)
        if "--hash" in line and not hashes:
            findings.append(issue("dependency_hash", "Malformed dependency hash"))
        requirements.append({"name": match[1] if match else None, "version": match[2] if match else None, "sha256": hashes})
    return requirements, findings


def inspect(path, kind):
    details, findings = {}, []
    try:
        findings.extend(secrets(path))
        if kind in {"executable", "script"}:
            findings.append(issue("executable", "Executable or script requires explicit policy approval"))
        if kind in {"csv", "jsonl", "parquet"}:
            details["dataset"], more = dataset(path, kind)
            findings.extend(more)
        if kind == "safetensors":
            details["tensors"] = inspect_safetensors(path)
        if kind == "pickle":
            with open(path, "rb") as stream:
                data = stream.read(MAX_INSPECT + 1)
            if len(data) > MAX_INSPECT:
                findings.append(issue("inspection_limit", "Pickle exceeds static inspection limit"))
            else:
                details["pickle"], more = inspect_pickle(data)
                findings.extend(more)
        if kind in {"zip", "tar"}:
            details["archive"], more = archive(path)
            findings.extend(more)
        if kind in {"json", "yaml"}:
            if Path(path).stat().st_size > MAX_INSPECT:
                findings.append(issue("inspection_limit", "Config exceeds inspection budget"))
            else:
                config = load(path)
                details["config_digest"] = digest(config)
                details["config"] = config
        if Path(path).name.startswith("requirements") and Path(path).suffix in {".txt", ".lock"}:
            details["dependencies"], more = dependencies(path)
            findings.extend(more)
        if Path(path).name in {"Pipfile.lock", "poetry.lock", "uv.lock"}:
            if Path(path).name == "Pipfile.lock":
                lock = load(path)
                packages = list(lock.get("default", {}).values()) + list(lock.get("develop", {}).values())
                valid = packages and all(str(p.get("version", "")).startswith("==") and p.get("hashes") for p in packages)
            else:
                import tomllib
                lock = tomllib.loads(Path(path).read_text(encoding="utf-8"))
                packages = lock.get("package", [])
                valid = packages and all(p.get("version") for p in packages)
            details["lock_packages"] = len(packages)
            if not valid:
                findings.append(issue("dependency_pin", "Lockfile has missing pins or required hashes"))
            distributions = []
            if Path(path).name in {"poetry.lock", "uv.lock"}:
                from urllib.parse import urlparse, unquote
                for package in packages:
                    for distribution in package.get("files", []) + package.get("wheels", []) + ([package["sdist"]] if package.get("sdist") else []):
                        filename = distribution.get("file") or Path(unquote(urlparse(distribution.get("url", "")).path)).name
                        hash_value = distribution.get("hash", "")
                        if filename and hash_value.startswith("sha256:") and re.fullmatch("[a-fA-F0-9]{64}", hash_value[7:]):
                            distributions.append({"filename": filename, "sha256": hash_value[7:].lower()})
                        else:
                            findings.append(issue("dependency_hash", "Lockfile distribution requires a valid SHA-256", package=package.get("name")))
            details["local_distributions"] = distributions
    except Exception as exc:
        findings.append(issue("malformed", "Static inspection failed", detail=str(exc)))
    return details, findings
