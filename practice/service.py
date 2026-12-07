"""Pocket Notes. Published team source; deliberately vulnerable training service."""

import json
import os
import sqlite3
from urllib.parse import parse_qs

DATABASE = os.environ.get("LAB_DATABASE", "/workspace/notes.db")


def app(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    query = parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True)
    status = "200 OK"
    content_type = "application/json; charset=utf-8"
    if path == "/":
        content_type = "text/html; charset=utf-8"
        body = """<!doctype html><html lang="uk"><meta charset="utf-8">
<title>Pocket Notes · локальний полігон</title>
<style>body{font:18px system-ui;max-width:760px;margin:60px auto;background:#111827;color:#e5e7eb}input,button{font:inherit;padding:10px}a{color:#93c5fd}</style>
<h1>Pocket Notes</h1><p>Пошук у публічних нотатках. Назва тестової нотатки: <b>hello</b>.</p>
<form action="/api/search"><input name="q" value="hello"><button>Шукати</button></form>
<p><a href="/api/notes/1">Публічна нотатка #1</a> · <a href="/health">Health</a></p>
<p>Вихідний код видається команді в архіві сервісу. Приватні нотатки належать чекеру.</p>
</html>"""
    elif path == "/health":
        body = {"ok": True, "service": "pocket-notes"}
    elif path == "/api/search":
        term = query.get("q", [""])[0][:200]
        try:
            with sqlite3.connect(DATABASE) as db:
                db.row_factory = sqlite3.Row
                rows = db.execute(
                    f"SELECT id, title, body FROM notes WHERE owner = 'public' AND title = '{term}'"
                ).fetchall()
            body = {"results": [dict(row) for row in rows]}
        except sqlite3.Error:
            status, body = "400 Bad Request", {"error": "Invalid search query"}
    elif path.startswith("/api/notes/"):
        note_id = path.rsplit("/", 1)[-1]
        with sqlite3.connect(DATABASE) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT id, owner, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
        if not row:
            status, body = "404 Not Found", {"error": "Not found"}
        elif row["owner"] != "public":
            status, body = "403 Forbidden", {"error": "Private note"}
        else:
            body = dict(row)
    else:
        status, body = "404 Not Found", {"error": "Not found"}
    encoded = (body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)).encode()
    start_response(
        status,
        [
            ("Content-Type", content_type),
            ("Content-Length", str(len(encoded))),
            ("Cache-Control", "no-store"),
        ],
    )
    return [encoded]
