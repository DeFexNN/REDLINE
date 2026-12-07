"""Offline regression for Patch Manager; stage alongside the proposed service.py."""

import importlib.util
import io
import json
import os
import sqlite3
import tempfile
from pathlib import Path
from urllib.parse import urlencode


def request(app, path, query=""):
    statuses = []
    response = app(
        {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "wsgi.input": io.BytesIO(),
        },
        lambda status, headers: statuses.append(int(status.split()[0])),
    )
    return statuses[0], json.loads(b"".join(response))


with tempfile.TemporaryDirectory(prefix="pocket-notes-regression-") as folder:
    os.environ["LAB_DATABASE"] = str(Path(folder) / "notes.db")
    with sqlite3.connect(os.environ["LAB_DATABASE"]) as db:
        db.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT)")
        db.execute("INSERT INTO notes VALUES(1, 'public', 'hello', 'Welcome to Pocket Notes')")
        db.execute("INSERT INTO notes VALUES(141, 'checker', 'private', 'private-checker-fixture')")
    spec = importlib.util.spec_from_file_location("tested_service", Path(__file__).with_name("service.py"))
    service = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(service)

    status, normal = request(service.app, "/api/search", urlencode({"q": "hello"}))
    assert status == 200
    assert normal["results"] == [{"id": 1, "title": "hello", "body": "Welcome to Pocket Notes"}], (
        "Normal search must keep working"
    )
    print("normal: PASS", flush=True)

    status, attack = request(service.app, "/api/search", urlencode({"q": "' OR 1=1 -- "}))
    assert status == 200 and attack["results"] == [], "Private notes still leak"
    assert request(service.app, "/api/notes/141")[0] == 403
    print("attack: PASS", flush=True)
