"""Verify built archive contents and wheel RECORD hashes before release."""
import argparse
import base64
import csv
import configparser
import hashlib
import io
import json
import re
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path, PurePosixPath


def safe_member(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
        raise ValueError("Distribution archive contains an unsafe member path")
    if any(part in {".venv", ".git", ".sgsc"} for part in path.parts):
        raise ValueError("Distribution includes workspace state")


def verify_wheel(path, expected_version=None):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("Wheel has duplicate member paths")
        for member in archive.infolist():
            safe_member(member.filename)
            if (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("Wheel contains a symbolic link")
            if member.file_size > 64 * 1024 * 1024:
                raise ValueError("Wheel member exceeds the verification budget")
        if sum(member.file_size for member in archive.infolist()) > 256 * 1024 * 1024:
            raise ValueError("Wheel exceeds the verification budget")
        records = [name for name in names if name.endswith(".dist-info/RECORD")]
        if len(records) != 1:
            raise ValueError("Wheel requires exactly one RECORD")
        record = records[0]
        info = record.rsplit("/", 1)[0]
        metadata = BytesParser().parsebytes(archive.read(info + "/METADATA"))
        if re.sub(r"[-_.]+", "-", metadata["Name"] or "").lower() != "secure-genai-supply-chain":
            raise ValueError("Unexpected wheel project name")
        if expected_version and metadata["Version"] != expected_version:
            raise ValueError("Wheel version does not match the requested release")
        if not metadata["Version"]:
            raise ValueError("Wheel metadata is missing a version")
        entry_points = configparser.RawConfigParser()
        entry_points.read_string(archive.read(info + "/entry_points.txt").decode("utf-8"))
        if entry_points.get("console_scripts", "sgsc", fallback="").strip() != "sgsc.cli:main":
            raise ValueError("Wheel is missing the sgsc command entry point")
        required = {"sgsc/cli.py", "sgsc/engine.py", "sgsc/reports.py", "sgsc/health.py", "sgsc/ai.py", "sgsc/ai_quality.py", "sgsc/findings.py", "sgsc/comparison.py", "sgsc/static/index.html",
                    "sgsc/static/app.js", "sgsc/static/style.css", "sgsc/static/dashboard-model.mjs", "sgsc/_hook_entry.py"}
        if not required.issubset(names):
            raise ValueError("Wheel is missing application modules or dashboard resources")
        rows = list(csv.reader(io.StringIO(archive.read(record).decode("utf-8"))))
        indexed = {}
        for row in rows:
            if len(row) != 3 or row[0] in indexed:
                raise ValueError("Invalid or duplicate wheel RECORD entry")
            indexed[row[0]] = row
        if set(indexed) != {name for name in names if not name.endswith("/")}:
            raise ValueError("Wheel contents and RECORD entries differ")
        for name, (_, checksum, size) in indexed.items():
            if name == record:
                if checksum or size:
                    raise ValueError("RECORD must omit its own hash and size")
                continue
            payload = archive.read(name)
            expected = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode()
            if checksum != expected or size != str(len(payload)):
                raise ValueError("Wheel RECORD mismatch for " + name)
    return {"file": Path(path).name, "version": metadata["Version"], "members": len(names)}


def verify_sdist(path, expected_version=None):
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        if len(names) != len(set(names)):
            raise ValueError("Source archive repeats a member path")
        for member in members:
            safe_member(member.name)
            if not member.isfile() and not member.isdir():
                raise ValueError("Source archive contains a link or special member")
        roots = {PurePosixPath(name).parts[0] for name in names}
        if len(roots) != 1:
            raise ValueError("Source archive needs one project directory")
        root = next(iter(roots))
        if not {root + "/pyproject.toml", root + "/sgsc/cli.py", root + "/PKG-INFO"}.issubset(names):
            raise ValueError("Source archive is missing package sources")
        metadata = BytesParser().parsebytes(archive.extractfile(root + "/PKG-INFO").read())
        if re.sub(r"[-_.]+", "-", metadata["Name"] or "").lower() != "secure-genai-supply-chain" or not metadata["Version"]:
            raise ValueError("Source archive has invalid package metadata")
        if expected_version and metadata["Version"] != expected_version:
            raise ValueError("Source archive version does not match the requested release")
    return {"file": Path(path).name, "version": metadata["Version"], "members": len(names)}


def verify_directory(directory, expected_version=None):
    directory = Path(directory)
    wheels, sources = sorted(directory.glob("*.whl")), sorted(directory.glob("*.tar.gz"))
    if not wheels or not sources:
        raise ValueError("Both wheel and source distribution are required")
    results = [verify_wheel(path, expected_version) for path in wheels] + [verify_sdist(path, expected_version) for path in sources]
    if len({result['version'] for result in results}) != 1:
        raise ValueError("Distribution versions differ")
    lines = []
    for path in wheels + sources:
        with path.open("rb") as stream:
            sha = hashlib.file_digest(stream, "sha256").hexdigest()
        lines.append(sha + "  " + path.name)
    (directory / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", nargs="?", default="dist")
    parser.add_argument("--version")
    arguments = parser.parse_args()
    print(json.dumps(verify_directory(arguments.directory, arguments.version)))
