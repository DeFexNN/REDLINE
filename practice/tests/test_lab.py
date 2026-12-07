import importlib.util
import json
import sqlite3
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

ROOT = Path(__file__).resolve().parents[1]


def module(name):
    spec = importlib.util.spec_from_file_location("practice_" + name, ROOT / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


organizer = module("organizer")


@pytest.fixture
def event(tmp_path):
    current = [1000.0]
    config = {
        "master": "M" * 64,
        "token": "T" * 64,
        "round_seconds": 300,
        "teams": {name: {"host": "127.0.0.1", "checker": "K" * 64} for name in ("own", "red", "blue")},
    }
    value = organizer.Event(config, tmp_path / "event.db", now=lambda: current[0])
    return value, current


def test_real_rotation_expiry_own_flag_and_persistence(event):
    value, current = event
    value.sample("own", 1, True)
    old = value.flag("red", 1)
    assert value.submit(value.flag("own", 1))["reason"] == "own-flag"
    assert value.submit(old)["status"] == "Accepted"
    assert value.submit(old)["reason"] == "already-submitted"
    current[0] += 300
    assert value.round()["round"] == 2
    assert value.flag("red", 2) != old
    assert value.submit(value.flag("blue", 1))["reason"] == "invalid-or-expired"
    assert value.submit(value.flag("blue", 2))["reason"] == "own-sla-zero"
    value.sample("own", 2, True)
    assert value.submit(value.flag("blue", 2))["status"] == "Accepted"
    reopened = organizer.Event(value.config, value.database, now=value.now)
    assert reopened.round()["round"] == 2
    assert reopened.status()["accepted"] == 2
    assert reopened.next_round()["round"] == 3
    assert reopened.round()["remaining_seconds"] == 300


def test_sla_multiplier_and_attempt_limit(event):
    value, _ = event
    value.sample("own", 1, True)
    value.sample("own", 1, False)
    flag = value.flag("red", 1)
    assert value.submit(flag)["points"] == 50
    for _ in range(9):
        assert value.submit(flag)["reason"] == "already-submitted"
    assert value.submit(flag)["reason"] == "attempt-limit"
    assert value.status()["accepted"] == 1
    assert value.status()["sla"][0]["percent"] == 50


def test_concurrent_submissions_accept_exactly_once(event):
    value, _ = event
    value.sample("own", 1, True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(value.submit, [value.flag("red", 1)] * 2))
    assert sorted(item["status"] for item in results) == ["Accepted", "Rejected"]
    assert value.status()["accepted"] == 1


def test_api_auth_and_actual_response_mapping(event, tmp_path):
    value, _ = event
    server = ThreadingHTTPServer(("127.0.0.1", 0), organizer.handler(value, tmp_path))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with pytest.raises(urllib.error.HTTPError) as error:
            opener.open(base + "/api/round", timeout=2)
        assert error.value.code == 401
        headers = {
            "Authorization": "Bearer " + value.config["token"],
            "Content-Type": "application/json",
        }
        with opener.open(urllib.request.Request(base + "/api/round", headers=headers), timeout=2) as response:
            data = json.load(response)["data"]
        assert data["round"] == 1
        assert data["starts_at"] <= data["server_time"] < data["ends_at"]
        value.sample("own", 1, True)
        request = urllib.request.Request(
            base + "/api/submit",
            data=json.dumps({"flag": value.flag("red", 1)}).encode(),
            headers=headers,
        )
        with opener.open(request, timeout=2) as response:
            assert json.load(response)["result"]["status"] == "Accepted"
        with opener.open(base + "/status", timeout=2) as response:
            public = response.read().decode()
        assert value.config["token"] not in public
        assert value.flag("red", 1) not in public
        with pytest.raises(urllib.error.HTTPError) as error:
            opener.open(
                urllib.request.Request(base + "/api/submit", data=b"{", headers=headers),
                timeout=2,
            )
        assert error.value.code == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_published_source_vulnerability_and_parameter_patch_preserve_sla(event, tmp_path, monkeypatch):
    value, _ = event
    runtime = module("runtime")
    root = tmp_path / "machine"
    root.mkdir()
    monkeypatch.setattr(runtime, "ROOT", root)
    monkeypatch.setattr(runtime, "SOURCE", root / "srv/app/service.py")
    monkeypatch.setattr(runtime, "SANDBOX", root / "srv/sandbox")
    monkeypatch.setattr(runtime, "DATABASE", root / "notes.db")
    monkeypatch.setenv("LAB_DATABASE", str(runtime.DATABASE))
    checker = tmp_path / "checker.txt"
    checker.write_text("K" * 64)
    monkeypatch.setattr(runtime, "CHECKER_KEY", checker)
    runtime.initialize()
    server = make_server("127.0.0.1", 0, runtime.application, handler_class=runtime.QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    for team in value.config["teams"].values():
        team["port"] = server.server_port
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://127.0.0.1:{server.server_port}"

    def search(term):
        with opener.open(base + "/api/search?" + urllib.parse.urlencode({"q": term}), timeout=2) as response:
            return json.load(response)["results"]

    try:
        value.check_once()
        flag = value.flag("blue", 1)
        assert (runtime.SANDBOX / "flag.txt").read_text().strip() == flag
        assert search("hello")[0]["body"] == "Welcome to Pocket Notes"
        assert any(row["body"] == flag for row in search("' OR 1=1 -- "))
        with pytest.raises(urllib.error.HTTPError) as error:
            opener.open(base + "/api/notes/141", timeout=2)
        assert error.value.code == 403
        source = runtime.SOURCE.read_text()
        vulnerable = "f\"SELECT id, title, body FROM notes WHERE owner = 'public' AND title = '{term}'\""
        fixed = "\"SELECT id, title, body FROM notes WHERE owner = 'public' AND title = ?\", (term,)"
        assert vulnerable in source
        runtime.SOURCE.write_text(source.replace(vulnerable, fixed))
        assert search("' OR 1=1 -- ") == []
        assert search("hello")[0]["body"] == "Welcome to Pocket Notes"
        value.check_once()
        assert all(item["percent"] == 100 for item in value.status()["sla"])
        runtime.SOURCE.write_text("this is invalid Python!!!")
        value.check_once()
        assert all(not item["last_ok"] for item in value.status()["sla"])
        # A source failure is recoverable; the machine and private database stay alive.
        with sqlite3.connect(runtime.DATABASE) as db:
            assert db.execute("SELECT count(*) FROM notes").fetchone()[0] == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
