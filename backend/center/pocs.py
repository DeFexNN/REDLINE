"""Offline PoC index over the local Exploit-DB CSV. No network, no execution."""

import csv
import os
import re
from pathlib import Path

MAX_RESULTS = 12
MAX_BYTES = 65536
FIELDS = ("id", "file", "description", "type", "platform", "codes", "verified")

_cache = {}


def root():
    return Path(os.getenv("CENTER_EXPLOITDB", "/usr/share/exploitdb"))


def available():
    return (root() / "files_exploits.csv").is_file()


def index():
    csv_path = root() / "files_exploits.csv"
    try:
        stat = csv_path.stat()
    except OSError:
        return []
    key = (str(csv_path), stat.st_mtime_ns, stat.st_size)
    if key in _cache:
        return _cache[key]
    rows = []
    with csv_path.open(newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            rows.append({field: row.get(field, "") for field in FIELDS})
    _cache.clear()
    _cache[key] = rows
    return rows


def normalize(value):
    return re.sub(r"[^a-z0-9]+", " ", (value or "").casefold()).strip()


def lookup(product, version):
    """Exact product token plus a major.minor version prefix; broad matches are dropped."""
    product = normalize(product)
    if len(product) < 3:
        return []
    short = ".".join((version or "").split(".")[:2])
    pattern = re.compile(rf"(?<![a-z0-9]){re.escape(product)}(?![a-z0-9])")
    base = root()
    found = []
    for row in index():
        description = normalize(row["description"])
        if not pattern.search(description):
            continue
        if short:
            score = 2 if version in row["description"] else 1 if short in row["description"] else 0
            if not score:
                continue
        else:
            score = 0
        path = base / row["file"]
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        found.append({**row, "available": bool(size), "size": size, "score": score})
    found.sort(key=lambda r: (r["score"], r["verified"] == "1"))
    return found[:MAX_RESULTS]


def read(poc_id):
    row = next((r for r in index() if r["id"] == str(poc_id)), None)
    if not row:
        raise ValueError("PoC is not in the local index")
    path = root() / row["file"]
    if not path.is_file():
        raise ValueError("PoC file is missing on this host")
    text = path.read_bytes()[:MAX_BYTES].decode("utf-8", errors="replace")
    return {**row, "text": text}
