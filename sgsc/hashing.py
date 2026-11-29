import hashlib
from pathlib import Path

from blake3 import blake3


def hash_file(path, chunk_size=1024 * 1024):
    if chunk_size < 1:
        raise ValueError("Chunk size must be positive")
    sha, blake = hashlib.sha256(), blake3()
    chunks = []
    with open(path, "rb") as stream:
        before = Path(path).stat()
        offset = 0
        while data := stream.read(chunk_size):
            sha.update(data)
            blake.update(data)
            chunks.append({"index": len(chunks), "offset": offset, "size": len(data),
                           "sha256": hashlib.sha256(data).hexdigest(), "blake3": blake3(data).hexdigest()})
            offset += len(data)
        after = Path(path).stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino) or offset != after.st_size:
        raise ValueError("File changed while hashing")
    return {"sha256": sha.hexdigest(), "blake3": blake.hexdigest(), "size": offset,
            "chunk_size": chunk_size, "chunks": chunks}


def byte_diff(left, right, limit=1000):
    """Stream both versions and retain bounded contiguous differing byte ranges."""
    ranges, offset, start = [], 0, None
    with open(left, "rb") as a, open(right, "rb") as b:
        while True:
            x, y = a.read(65536), b.read(65536)
            if not x and not y:
                break
            for index in range(max(len(x), len(y))):
                different = index >= len(x) or index >= len(y) or x[index] != y[index]
                if different and start is None:
                    start = offset + index
                if not different and start is not None:
                    ranges.append([start, offset + index])
                    start = None
                    if len(ranges) >= limit:
                        return {"ranges": ranges, "truncated": True}
            offset += max(len(x), len(y))
    if start is not None:
        ranges.append([start, offset])
    return {"ranges": ranges, "truncated": False}
