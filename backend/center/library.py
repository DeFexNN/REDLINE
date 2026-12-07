"""Read-only local reference library. Entries never authorize script execution."""

import hashlib
import os
import re
import sqlite3
from pathlib import Path

MAX_TEXT = 65536


def root():
    return Path(os.getenv("CENTER_LIBRARY", "/library"))


def connection():
    path = root() / "catalog.sqlite3"
    if not path.is_file():
        return None
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True, timeout=2)
    db.row_factory = sqlite3.Row
    return db


def stats():
    db = connection()
    if db is None:
        return {"available": False, "files": 0, "guides": 0, "links": 0, "sources": []}
    with db:
        sources = [dict(r) for r in db.execute("SELECT * FROM sources ORDER BY name")]
        counts = dict(db.execute("SELECT kind, count(*) FROM items GROUP BY kind").fetchall())
    db.close()
    return {
        "available": True,
        "files": sum(v for k, v in counts.items() if k not in ("link", "guide")),
        "guides": counts.get("guide", 0),
        "links": counts.get("link", 0),
        "sources": sources,
    }


def public(row):
    return {
        k: row[k] for k in ("id", "source", "title", "kind", "codes", "url", "sha256", "size", "restricted")
    }


def search(query, source="", offset=0, limit=30):
    query = query.strip()[:200]
    terms = re.findall(r"[\w]+(?:[.-][\w]+)*", query, re.UNICODE)[:10]
    db = connection()
    if db is None:
        return {"available": False, "items": [], "total": 0}
    limit, offset = max(1, min(limit, 50)), max(0, min(offset, 10000))
    where, args = [], []
    if terms:
        where.append("items.rowid IN (SELECT rowid FROM entries WHERE entries MATCH ?)")
        args.append(" AND ".join('"' + t.replace('"', '""') + '"' for t in terms))
    if source:
        where.append("source = ?")
        args.append(source[:40])
    clause = " WHERE " + " AND ".join(where) if where else ""
    try:
        total = db.execute("SELECT count(*) FROM items" + clause, args).fetchone()[0]
        rows = db.execute(
            "SELECT * FROM items"
            + clause
            + " ORDER BY restricted, CASE WHEN kind='link' THEN 1 ELSE 0 END, CASE WHEN instr(lower(title),lower(?))>0 THEN 0 ELSE 1 END, title, id LIMIT ? OFFSET ?",
            [*args, query, limit, offset],
        ).fetchall()
        return {
            "available": True,
            "items": [public(r) for r in rows],
            "total": total,
            "offset": offset,
            "limit": limit,
            "review_required": True,
        }
    finally:
        db.close()


def read(entry_id):
    db = connection()
    if db is None:
        raise ValueError("Бібліотеку ще не підключено")
    try:
        row = db.execute("SELECT * FROM items WHERE id = ?", (entry_id,)).fetchone()
        if not row:
            raise ValueError("Такого запису в бібліотеці немає")
        result = public(row)
        if row["kind"] == "link":
            return {
                **result,
                "text": "Це посилання на приклад. Його код ще не завантажено й не перевірено.",
                "truncated": False,
            }
        base = (
            Path(os.getenv("CENTER_EXPLOITDB", "/usr/share/exploitdb"))
            if row["source"] == "exploitdb"
            else root()
        )
        relative = Path(row["file"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Некоректний шлях у бібліотеці")
        path = (base / relative).resolve(strict=True)
        if not path.is_relative_to(base.resolve()) or not path.is_file():
            raise ValueError("Файл виходить за межі бібліотеки")
        # Catalog generation caps reference files at 2 MiB. Recheck before reading.
        if path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError("Файл перевищує межу перегляду")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError("Файл змінився. Потрібно оновити бібліотеку")
        return {
            **result,
            "text": data[:MAX_TEXT].decode("utf-8", errors="replace"),
            "truncated": len(data) > MAX_TEXT,
            "review_required": True,
        }
    finally:
        db.close()


def candidates(product, version):
    if not product or len(product.strip()) < 3:
        return []

    def normalized(value):
        return " " + re.sub(r"[^a-z0-9]+", " ", value.casefold()).strip() + " "

    def named(rows):
        return [r for r in rows if normalized(product) in normalized(r["title"])][:5]

    matches = named(search(product + " " + version, limit=50)["items"]) if version else []
    return matches or named(search(product, limit=50)["items"])
