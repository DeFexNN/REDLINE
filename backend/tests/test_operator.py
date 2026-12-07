import ast
import io
import json
import sqlite3
import tarfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select
from test_competition import active_local_clock
from test_fleet import setup_game, wait_until
from test_runner import create_script, image_available, wait_run

from center.db import DB, Document, Flag
from center.patch_recipes import PatchRecipe, prepare_patch
from center.recipes import Flow, import_request, passport, read_sources
from center.security import decrypt


@pytest.fixture
def flow_server():
    class Handler(BaseHTTPRequestHandler):
        calls = []

        def log_message(self, *args):
            pass

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            self.calls.append(("POST", self.path))
            if self.path != "/login" or data != {"password": "round-secret"}:
                self.send_error(403)
                return
            self.respond({"data": {"token": "session-value", "id": 7}}, cookie=True)

        def do_GET(self):
            self.calls.append(("GET", self.path))
            if (
                self.path != "/items/7"
                or self.headers.get("Cookie") != "sid=known-session"
                or self.headers.get("Authorization") != "Bearer session-value"
            ):
                self.send_error(403)
                return
            self.respond({"data": {"flag": "LIVE-789"}})

        def respond(self, value, cookie=False):
            data = json.dumps(value).encode()
            self.send_response(200)
            if cookie:
                self.send_header("Set-Cookie", "sid=known-session; HttpOnly; Path=/")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.2", 0), Handler)
    server.calls = Handler.calls
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=3)
    server.server_close()


def flow_body(target_id):
    return {
        "target_id": target_id,
        "name": "login capture collector",
        "secret_bindings": {"PASSWORD": "service-password"},
        "steps": [
            {
                "method": "POST",
                "path": "/login",
                "body_kind": "json",
                "body": '{"password":"{{PASSWORD}}"}',
                "captures": [{"name": "SESSION", "path": "data.token"}, {"name": "ITEM", "path": "data.id"}],
            },
            {
                "method": "GET",
                "path": "/items/{{ITEM|url}}",
                "headers": {"Authorization": "Bearer {{SESSION}}"},
                "emit": True,
                "emit_field": "data.flag",
            },
        ],
    }


def test_curl_and_raw_import_are_data_with_vault_placeholders(captain, tmp_path):
    raw = 'curl \'http://127.0.0.2/data?token=query-private\' -H \'Authorization: Bearer header-private\' --data-raw \'{"password":"body-private","value":"$(touch unwanted)"}\''
    result = captain.post("/api/operator/http/import", json={"text": raw})
    assert result.status_code == 200, result.text
    assert result.headers["cache-control"] == "no-store"
    data = result.json()
    assert len(data["secrets"]) == 3
    assert not any(
        value in json.dumps(data["step"]) for value in ("query-private", "header-private", "body-private")
    )
    assert data["network_requests"] == 0 and not (tmp_path / "unwanted").exists()
    assert data["step"]["method"] == "POST"
    form = import_request(
        "POST /login HTTP/1.1\r\nHost: 127.0.0.2\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice&password=form-private"
    )
    assert "form-private" not in form["step"]["body"]
    assert form["secrets"][0]["value"] == "form-private"
    for request in (
        "curl http://127.0.0.2 --data-binary @/etc/passwd",
        "curl -L http://127.0.0.2",
        "curl file:///etc/passwd",
    ):
        assert captain.post("/api/operator/http/import", json={"text": request}).status_code == 400
    with DB() as db:
        assert not any("private" in str(doc.body) for doc in db.scalars(select(Document)))


def test_flow_validation_and_scope_are_not_bypassed(captain):
    for extra in (
        {"headers": {"Host": "outside"}},
        {"headers": {"Authorization": "Bearer plain-secret"}},
        {"body_kind": "json", "body": '{"password":"plain-secret"}'},
        {"body_kind": "text", "body": "password=plain-secret"},
        {"path": "//outside.test/a"},
        {"path": "/{{UNDEFINED}}"},
    ):
        with pytest.raises(ValueError):
            Flow.model_validate({"target_id": 1, "steps": [{"path": "/", **extra}]})
    assert (
        captain.post(
            "/api/operator/http/projects", json={"target_id": 999, "steps": [{"path": "/"}]}
        ).status_code
        == 404
    )
    assert captain.get("/api/operator/help?topic=macro").json()["ai"] is False
    assert any(a["id"] == "macro" for a in captain.get("/api/operator/help?topic=macro").json()["articles"])


@pytest.mark.skipif(not image_available("python"), reason="Python worker unavailable")
def test_actual_http_flow_cookies_capture_secret_and_parser(captain, flow_server):
    target = setup_game(captain, flow_server)
    cfg = captain.get("/api/settings").json()
    cfg["flag_pattern"] = "LIVE-[0-9]{3}"
    assert captain.put("/api/settings", json=cfg).status_code == 200
    assert (
        captain.post("/api/secrets", json={"name": "service-password", "value": "round-secret"}).status_code
        == 200
    )
    response = captain.post("/api/operator/http/projects", json=flow_body(target["id"]))
    assert response.status_code == 200, response.text
    doc = response.json()
    assert "round-secret" not in json.dumps(doc)
    ast.parse(doc["body"]["files"]["main.py"])
    response = captain.post(f"/api/scripts/{doc['id']}/run", json={"network_enabled": True, "timeout": 15})
    assert response.status_code == 200, response.text
    rid = response.json()["id"]
    run = wait_run(captain, rid)
    assert run["status"] == "Succeeded", run
    assert "[FLAG → INBOX]" in run["output"]
    assert flow_server.calls == [("POST", "/login"), ("GET", "/items/7")]
    detail = captain.get(f"/api/operator/runs/{rid}/diagnostics").json()
    assert detail["metrics"]["new"] == detail["metrics"]["matches"] == 1
    assert detail["flags"] == {"New": 1}
    assert "round-secret" not in json.dumps(detail)
    with DB() as db:
        assert [decrypt(f.value) for f in db.scalars(select(Flag))] == ["LIVE-789"]


@pytest.mark.skipif(not image_available("python"), reason="Python worker unavailable")
def test_macro_waits_for_prompt_without_newline_and_collects_flag(captain):
    cfg = active_local_clock(captain)
    cfg["flag_pattern"] = "LIVE-[0-9]{3}"
    captain.put("/api/settings", json=cfg)
    sid = create_script(
        captain,
        'print("ready>",end="",flush=True)\nassert input()=="cat flag.txt"\nprint("LIVE-123",flush=True)\nprint("again>",end="",flush=True)\nassert input()=="exit"',
        stdin_macro={
            "enabled": True,
            "close_after": True,
            "steps": [
                {"data": "cat flag.txt", "wait_for": "ready>", "delay_ms": 0},
                {"data": "exit", "wait_for": "again>", "delay_ms": 0},
            ],
        },
    )
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 10}).json()["id"]
    run = wait_run(captain, rid)
    assert run["status"] == "Succeeded", run
    metrics = captain.get(f"/api/operator/runs/{rid}/diagnostics").json()["metrics"]
    assert metrics["macro_sent"] == 2 and metrics["new"] == 1
    body = captain.get("/api/documents/scripts").json()[0]["body"]
    body["stdin_macro"]["steps"][0]["wait_for"] = "never-seen"
    body["stdin_macro"]["steps"][0]["timeout"] = 1
    assert (
        captain.put(
            f"/api/documents/scripts/{sid}", json={"name": "bad-prompt", "revision": 1, "body": body}
        ).status_code
        == 200
    )
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 5}).json()["id"]
    assert wait_run(captain, rid)["status"] == "TimedOut"
    assert captain.get(f"/api/operator/runs/{rid}/diagnostics").json()["issues"][0]["code"] == "timeout"


@pytest.mark.skipif(not image_available("python"), reason="Python worker unavailable")
def test_quick_campaign_preserves_profile_and_rejects_changed_script(captain, flow_server):
    setup_game(captain, flow_server)
    sid = create_script(
        captain,
        'import os,sys\nassert os.environ["PROFILE"]=="kept-private"\nassert os.environ["ADCC_CUSTOM"]=="kept-custom"\nassert sys.argv[1:]==["known-arg"]\nprint("done")',
    )
    rid = captain.post(
        f"/api/scripts/{sid}/run",
        json={
            "env": {"PROFILE": "kept-private", "ADCC_CUSTOM": "kept-custom"},
            "args": ["known-arg"],
            "timeout": 15,
            "memory_mb": 128,
            "cpus": 0.25,
        },
    ).json()["id"]
    assert wait_run(captain, rid)["status"] == "Succeeded"
    preview = captain.get(f"/api/operator/runs/{rid}/campaign-preview").json()
    assert preview["eligible"]
    request = {k: preview[k] for k in ("script_digest", "scope_digest")}
    request.update(service="web", confirmed=True)
    response = captain.post(f"/api/operator/runs/{rid}/campaign", json=request)
    assert response.status_code == 200, response.text
    cid = response.json()["id"]
    assert response.json()["enabled"] is False
    with DB() as db:
        profile = db.get(Document, cid).body["run_profile"]
        assert "kept-private" not in profile
        decoded = json.loads(decrypt(profile))
        assert decoded["env"] == {"PROFILE": "kept-private", "ADCC_CUSTOM": "kept-custom"}
        assert decoded["memory_mb"] == 128 and decoded["cpus"] == 0.25
    assert (
        captain.post(f"/api/automation/campaigns/{cid}/approve", json={"confirmed": True}).status_code == 200
    )
    jobs = wait_until(
        captain,
        lambda: (lambda jobs: jobs if jobs and jobs[0]["body"]["status"] == "Succeeded" else None)(
            captain.get("/api/automation/jobs").json()
        ),
    )
    assert jobs[0]["body"]["run_id"] != rid
    captain.post(f"/api/automation/campaigns/{cid}/pause")
    script = captain.get("/api/documents/scripts").json()[0]
    script["body"]["code"] += "\n# change"
    captain.put(f"/api/documents/scripts/{sid}", json=script)
    assert not captain.get(f"/api/operator/runs/{rid}/campaign-preview").json()["eligible"]
    assert captain.post(f"/api/operator/runs/{rid}/campaign", json=request).status_code == 409


def test_parser_corpus_multisets_encrypted_storage_and_permissions(captain, client):
    cases = [
        {"name": "first", "text": "flag=LIVE-123\nid=LIVE-999", "expected": ["LIVE-123"]},
        {"name": "rotated", "text": "flag=LIVE-789\nflag=LIVE-789", "expected": ["LIVE-789", "LIVE-789"]},
    ]
    body = {"pattern": r"(?<=flag=)LIVE-[0-9]{3}", "cases": cases}
    assert captain.post("/api/operator/parser/corpus", json=body).json()["passed"]
    wrong = captain.post("/api/operator/parser/corpus", json={**body, "pattern": r"LIVE-[0-9]{3}"}).json()
    assert not wrong["passed"] and wrong["cases"][0]["extra"] == ["LIVE-999"]
    cid = captain.post("/api/operator/parser/corpora", json={**body, "name": "known-corpus"}).json()["id"]
    with DB() as db:
        assert "LIVE-123" not in str(db.get(Document, cid).body)
        assert list(db.scalars(select(Flag))) == []
    response = captain.get(f"/api/operator/parser/corpora/{cid}")
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["cases"] == cases
    assert captain.delete(f"/api/operator/parser/corpora/{cid}").status_code == 200
    client.cookies.clear()
    assert client.get("/api/operator/parser/corpora").status_code == 401


def test_source_passport_archive_limits_and_no_code_execution(captain, tmp_path):
    source = 'import os\n@app.get("/items")\ndef items():\n    return db.execute(f"SELECT x FROM t WHERE id={item}")\n'
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("app.py", source)
        archive.writestr("Dockerfile", 'FROM python:3.12\nEXPOSE 8080\nCMD ["python", "app.py"]\n')
        archive.writestr("package.json", '{"dependencies":{"express":"4"}}')
    result = captain.post("/api/operator/passport/upload", files={"file": ("source.zip", data.getvalue())})
    assert result.status_code == 200, result.text
    report = result.json()
    assert report["languages"] == ["Python"] and report["ports"] == [8080]
    assert report["routes"][0]["path"] == "/items"
    assert report["findings"][0]["recipe_id"] == "python-sqlite"
    assert report["source_files"]["app.py"] == source and report["network_requests"] == 0
    assert passport({"danger.py": f'open({str(tmp_path / "ran")!r},"w").write("no")'})
    assert not (tmp_path / "ran").exists()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("../escape.py", "bad")
    with pytest.raises(ValueError):
        read_sources("bad.zip", data.getvalue())
    assert (
        captain.post("/api/operator/passport/upload", files={"file": ("bad.zip", b"bad")}).status_code == 400
    )
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        member = tarfile.TarInfo("link")
        member.type = tarfile.SYMTYPE
        member.linkname = "/etc/passwd"
        archive.addfile(member)
    with pytest.raises(ValueError):
        read_sources("bad.tar", data.getvalue())


def test_sqlite_recipe_closes_actual_injection_and_keeps_normal_query(captain):
    source = "def lookup(db, name):\n    return db.execute(f\"SELECT value FROM items WHERE name='{name}'\").fetchall()\n"
    preview = prepare_patch(PatchRecipe(recipe_id="python-sqlite", source=source))
    assert not preview["requires_line"] and "?" in preview["modified"]
    db = sqlite3.connect(":memory:")
    db.execute("create table items(name text, value text)")
    db.executemany("insert into items values(?,?)", [("own", "normal-value"), ("other", "protected-value")])
    old, new = {}, {}
    exec(source, old)
    exec(preview["modified"], new)
    assert old["lookup"](db, "x' OR 1=1 --") == [("normal-value",), ("protected-value",)]
    assert new["lookup"](db, "own") == [("normal-value",)]
    assert new["lookup"](db, "x' OR 1=1 --") == []
    response = captain.post(
        "/api/operator/patch-recipes/preview", json={"recipe_id": "python-sqlite", "source": "x=1"}
    )
    assert response.status_code == 400


def test_path_subprocess_and_owner_recipe_boundaries(captain, tmp_path):
    source = "import os\ndef load(root, name):\n    return open(os.path.join(root, name)).read()\n"
    result = prepare_patch(PatchRecipe(recipe_id="python-path", source=source))
    namespace = {}
    exec(result["modified"], namespace)
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (allowed / "ok").write_text("kept")
    (tmp_path / "private").write_text("protected")
    assert namespace["load"](allowed, "ok") == "kept"
    with pytest.raises(PermissionError):
        namespace["load"](allowed, "../private")
    output = prepare_patch(
        PatchRecipe(
            recipe_id="python-subprocess",
            source='import subprocess\ndef run(value):\n    return subprocess.check_output(f"echo {value}", shell=True)',
        )
    )
    assert "shell=False" in output["modified"] and "['echo', value]" in output["modified"]
    owner = "from flask import abort\ndef handler():\n    record = find()\n    return record\n"
    output = prepare_patch(PatchRecipe(recipe_id="python-flask-owner", source=owner, line=3))
    assert "_adcc_abort(403)" in output["modified"]
    with pytest.raises(ValueError):
        prepare_patch(
            PatchRecipe(
                recipe_id="python-flask-owner", source=owner, line=3, owner='__import__("os").system("true")'
            )
        )


@pytest.mark.skipif(not image_available("python"), reason="Python worker unavailable")
def test_recorded_wsgi_regression_fails_leak_and_passes_patched_source(captain, flow_server):
    target = setup_game(captain, flow_server)
    body = {
        "flow": {"target_id": target["id"], "steps": [{"path": "/normal"}, {"path": "/attack"}]},
        "normal_steps": [1],
        "attack_steps": [2],
        "normal": [{"contains": "working"}],
        "attack": [{"absent_pattern": r"LIVE-[0-9]{3}"}],
    }
    response = captain.post("/api/operator/regression/preview", json=body)
    assert response.status_code == 200, response.text
    test = response.json()["test_code"]
    ast.parse(test)
    source = 'def app(env, start):\n    start("200 OK", [("Content-Type", "text/plain")])\n    return [b"working" if env["PATH_INFO"]=="/normal" else b"LIVE-123"]\n'
    sid = create_script(
        captain, "", files={"main.py": test, "service.py": source}, entrypoint="main.py", collect_flags=False
    )
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 10}).json()["id"]
    assert wait_run(captain, rid)["status"] == "Failed"
    script = next(d for d in captain.get("/api/documents/scripts").json() if d["id"] == sid)
    script["body"]["files"]["service.py"] = source.replace('b"LIVE-123"', 'b"denied"')
    captain.put(f"/api/documents/scripts/{sid}", json=script)
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 10}).json()["id"]
    run = wait_run(captain, rid)
    assert run["status"] == "Succeeded", run
    assert "normal: PASS" in run["output"] and "attack: PASS" in run["output"]
    assert not captain.get("/api/flags").json()


@pytest.mark.parametrize(
    "extra",
    [
        {"stdin_macro": {"enabled": True, "steps": []}},
        {"stdin_macro": {"enabled": True, "steps": [{"data": "a\nb"}]}},
        {"secret_bindings": {"LD_PRELOAD": "name"}},
        {"collect_flags": "no"},
    ],
)
def test_invalid_authoring_metadata_is_rejected(captain, extra):
    assert (
        captain.post(
            "/api/documents/scripts", json={"name": "bad", "body": {"code": "", **extra}}
        ).status_code
        == 400
    )
