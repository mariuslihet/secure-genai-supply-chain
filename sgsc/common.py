import hashlib
import json
import math
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

import yaml


def now():
    return datetime.now(timezone.utc).isoformat()


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def load(path):
    text = Path(path).read_text(encoding="utf-8-sig")
    value = yaml.safe_load(text) if Path(path).suffix.lower() in {".yaml", ".yml"} else json.loads(text)
    canonical(value)
    return value


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = yaml.safe_dump(value, sort_keys=True, allow_unicode=True) if path.suffix.lower() in {".yaml", ".yml"} else json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False)
    path.write_text(text + "\n", encoding="utf-8")


def contained(root, relative):
    """Validate portable manifest paths and resolve every symlink component."""
    if not isinstance(relative, str) or not relative or "\\" in relative or ":" in relative:
        raise ValueError("Invalid artifact path")
    portable = PurePosixPath(relative)
    if portable.is_absolute() or ".." in portable.parts:
        raise ValueError("Path escapes artifact root")
    target = Path(root).resolve() / relative
    if not target.resolve().is_relative_to(Path(root).resolve()):
        raise ValueError("Symlink escapes artifact root")
    return target


def normalize_row(value):
    if isinstance(value, dict):
        return {str(k): normalize_row(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [normalize_row(v) for v in value]
    if isinstance(value, bytes):
        return {"bytes_hex": value.hex()}
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, (datetime,)):
        return value.isoformat()
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    return str(value)
