from datetime import datetime

import pytest
from sqlalchemy import select
from test_network import configure

from center.config import Settings, clock
from center.db import DB, Flag
from center.flags import valid_flag
from center.network import ScopeError, validate_url
from center.security import decrypt


def test_auth_required(client):
    assert client.get("/api/dashboard").status_code == 401
    assert client.get("/api/settings").status_code == 401


def test_csrf_and_origin(captain):
    assert captain.post("/api/emergency", headers={"Origin": "http://evil.test"}).status_code == 403
    assert captain.post("/api/emergency", headers={"X-Center-Request": ""}).status_code == 403


def test_live_only_and_no_synthetic_statistics(captain):
    data = captain.get("/api/dashboard").json()
    assert data["mode"] == "live" and data["scoreboard"] is None
    assert data["services"] == []
    assert captain.post("/api/simulation/start").status_code == 404
    cfg = captain.get("/api/settings").json()
    cfg["mode"] = "simulation"
    assert captain.put("/api/settings", json=cfg).status_code == 422


def test_real_flag_lifecycle_and_encrypted_storage(captain, mock_server):
    configure(captain, mock_server)
    r = captain.post("/api/flags", json={"values": ["LIVE-123", "LIVE-999"]}).json()
    assert r["new"] == 2
    assert captain.post("/api/flags", json={"values": ["LIVE-123"]}).json()["duplicate"] == 1
    results = captain.post("/api/flags/submit").json()
    assert [r["status"] for r in results] == ["Accepted", "Rejected"]
    assert captain.post("/api/flags/submit").json() == []
    flags = captain.get("/api/flags").json()
    assert all(f["attempts"] == 1 and "value" not in f for f in flags)
    with DB() as db:
        f = db.scalar(select(Flag))
        assert not f.value.startswith("LIVE-")
        assert decrypt(f.value).startswith("LIVE-")


def test_uncertain_submission_never_retried(captain, mock_server, monkeypatch):
    configure(captain, mock_server)
    captain.post("/api/flags", json={"values": ["LIVE-123"]})
    calls = []

    async def uncertain(*args, **kwargs):
        calls.append(1)
        raise TimeoutError("Receipt unknown")

    monkeypatch.setattr("center.flags.official_request", uncertain)
    assert captain.post("/api/flags/submit").json()[0]["status"] == "Error"
    assert captain.post("/api/flags/submit").json() == []
    flags = captain.get("/api/flags").json()
    assert len(calls) == 1 and len(flags) == 1 and flags[0]["attempts"] == 1


def test_invalid_flags_and_custom_regex(captain):
    assert captain.post("/api/flags", json={"values": ["anything"]}).status_code == 400
    cfg = captain.get("/api/settings").json()
    cfg["flag_pattern"] = "CUSTOM-[0-9]{4}"
    captain.put("/api/settings", json=cfg)
    result = captain.post("/api/flags", json={"values": ["CUSTOM-1234", "bad", "CUSTOM-1234"]}).json()
    assert result == {"new": 1, "invalid": 1, "duplicate": 1}
    assert not valid_flag("a" * 4000 + "!", "(a+)+$")


def test_clock_timezone_and_boundaries():
    cfg = Settings(clock_source="local")
    start = datetime.fromisoformat(cfg.start).timestamp()
    assert clock(cfg, start - 1)["round"] == 0
    assert clock(cfg, start)["round"] == 1
    assert clock(cfg, start + 300)["round"] == 2
    assert clock(cfg, start + 300)["remaining"] == 300
    assert clock(cfg, datetime.fromisoformat(cfg.end).timestamp())["finished"]
    with pytest.raises(ValueError):
        Settings(start="2026-12-09T09:05:00")


def test_scope_default_deny():
    with pytest.raises(ScopeError):
        validate_url("http://127.0.0.1:9000/", Settings())


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com:9000/",
        "http://127.0.0.2:9000/",
        "http://127.0.0.1:9001/",
        "http://user:pass@127.0.0.1:9000/",
        "http://169.254.169.254/",
        "file:///etc/passwd",
        "http://127.0.0.1:9000/#fragment",
    ],
)
def test_scope_bypass_rejected(url):
    cfg = Settings(allowed_cidrs=["127.0.0.1/32"], allowed_origins=["http://127.0.0.1:9000"])
    with pytest.raises(ScopeError):
        validate_url(url, cfg)


def test_scope_allowed_and_emergency():
    cfg = Settings(allowed_cidrs=["127.0.0.1/32"], allowed_origins=["http://127.0.0.1:9000"])
    assert validate_url("http://127.0.0.1:9000/health", cfg)
    cfg.emergency = True
    with pytest.raises(ScopeError):
        validate_url("http://127.0.0.1:9000/", cfg)
    cfg.emergency = False
    cfg.mode = "simulation"
    with pytest.raises(ScopeError):
        validate_url("http://127.0.0.1:9000/", cfg)


def test_endpoint_validation():
    from center.config import Endpoint

    for path in ["//evil/", "http://evil/", "/../secret", "/%2e%2e", "/foo?bar=1", "/\\evil"]:
        with pytest.raises(ValueError):
            Endpoint(path=path)


def test_versions_optimistic_conflict(captain):
    doc = captain.post(
        "/api/documents/scripts",
        json={"name": "check.py", "body": {"language": "python", "code": "print(1)"}},
    ).json()
    data = {"name": doc["name"], "body": {"language": "python", "code": "print(2)"}, "revision": 1}
    assert captain.put(f"/api/documents/scripts/{doc['id']}", json=data).status_code == 200
    assert captain.put(f"/api/documents/scripts/{doc['id']}", json=data).status_code == 409
    assert len(captain.get(f"/api/versions/{doc['id']}").json()) == 2


def test_rbac_observer_cannot_write(captain):
    assert (
        captain.post(
            "/api/users", json={"name": "observer", "password": "long-passphrase-here", "role": "Observer"}
        ).status_code
        == 200
    )
    captain.post("/api/logout")
    assert (
        captain.post("/api/login", json={"name": "observer", "password": "long-passphrase-here"}).status_code
        == 200
    )
    assert captain.get("/api/dashboard").status_code == 200
    for url, body in [
        ("/api/secrets", {"name": "test", "value": "secret"}),
        ("/api/users", {"name": "x", "password": "long-passphrase", "role": "Captain"}),
        ("/api/documents/scripts", {"name": "x", "body": {"language": "python", "code": "print(1)"}}),
    ]:
        assert captain.post(url, json=body).status_code == 403
    assert captain.get("/api/secrets").status_code == 403


def test_secret_never_read_back(captain):
    value = "this-is-a-secret-42"
    assert captain.post("/api/secrets", json={"name": "api-token", "value": value}).status_code == 200
    assert value not in captain.get("/api/secrets").text
    assert value not in captain.get("/api/events").text
    assert (
        captain.post("/api/secrets", json={"name": "ssh", "value": "-----BEGIN PRIVATE KEY-----"}).status_code
        == 400
    )


def test_no_host_execution_fallback(captain):
    assert (
        captain.post(
            "/api/documents/scripts", json={"name": "x", "body": {"language": "host-shell", "code": "id"}}
        ).status_code
        == 400
    )
    assert captain.post("/api/scripts/1/run", json={"env": {"BASH_ENV": "/tmp/a"}}).status_code == 422
    assert captain.post("/api/scripts/1/run", json={"timeout": 9999}).status_code == 422


def test_emergency_blocks_dispatch(captain):
    captain.post("/api/emergency")
    cfg = captain.get("/api/settings").json()
    assert cfg["emergency"]
    assert captain.post("/api/flags/submit").status_code == 400
    assert captain.post("/api/resume").status_code == 200
    assert not captain.get("/api/settings").json()["emergency"]


def test_import_atomic_validation_and_export(captain):
    body = {
        "format": "adcc/v1",
        "kind": "scripts",
        "documents": [
            {"name": "okay", "body": {"code": "print(1)", "language": "python"}},
            {"name": "bad", "body": {"code": "bad", "language": "invalid"}},
        ],
    }
    assert captain.post("/api/import/scripts", json=body).status_code == 400
    assert captain.get("/api/documents/scripts").json() == []
    body["documents"].pop()
    assert captain.post("/api/import/scripts", json=body).json()["imported"] == 1
    assert captain.get("/api/export/scripts").json()["format"] == "adcc/v1"


def test_workflow_cycles_rejected(captain):
    nodes = [{"id": "a", "data": {"kind": "manual"}}, {"id": "b", "data": {"kind": "log"}}]
    edges = [{"source": "a", "target": "b"}, {"source": "b", "target": "a"}]
    assert (
        captain.post(
            "/api/documents/workflows", json={"name": "cycle", "body": {"nodes": nodes, "edges": edges}}
        ).status_code
        == 400
    )


def test_workflow_execution(captain):
    doc = captain.post(
        "/api/documents/workflows",
        json={
            "name": "pipeline",
            "body": {
                "nodes": [
                    {"id": "a", "data": {"kind": "manual", "input": {"hello": "world"}}},
                    {"id": "b", "data": {"kind": "log", "message": "Workflow reached logger"}},
                ],
                "edges": [{"source": "a", "target": "b"}],
            },
        },
    ).json()
    assert captain.post(f"/api/workflows/{doc['id']}/run").status_code == 200
    import time

    for _ in range(40):
        execution = captain.get("/api/executions").json()[0]
        if execution["body"]["status"] != "Running":
            break
        time.sleep(0.05)
    assert execution["body"]["status"] == "Succeeded"
    assert len(execution["body"]["steps"]) == 2


def test_backup_path_traversal(captain):
    r = captain.post("/api/backup")
    assert r.status_code == 200
    name = r.json()["filename"]
    assert captain.get("/api/backup/" + name).content[:16] == b"SQLite format 3\x00"
    assert captain.get("/api/backup/vault.key").status_code == 404


def test_git_snapshot(captain):
    doc = captain.post("/api/documents/notes", json={"name": "ops", "body": {"content": "# Ops"}}).json()
    result = captain.post(f"/api/git/{doc['id']}")
    assert result.status_code == 200, result.text
    assert len(result.json()["commit"]) == 40


def test_ws_requires_auth(client):
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws"):
            pass


def test_ws_stream(captain):
    with captain.websocket_connect("/ws") as ws:
        data = ws.receive_json()
        assert data["mode"] == "live"
        assert "clock" in data and "services" in data


def test_offline_restore_refuses_live_coordinator(captain):
    from center.cli import restore
    from center.db import DATA

    filename = captain.post("/api/backup").json()["filename"]
    with pytest.raises(ValueError, match="Stop the coordinator"):
        restore(DATA, DATA / "backups" / filename)


def test_global_search_excludes_vault(captain):
    captain.post(
        "/api/documents/notes",
        json={"name": "SLA checklist", "body": {"content": "Keep service availability high"}},
    )
    captain.post(
        "/api/documents/scripts",
        json={"name": "availability.py", "body": {"language": "python", "code": 'print("availability")'}},
    )
    captain.post("/api/secrets", json={"name": "hidden", "value": "availability-secret-2026"})
    matches = captain.get("/api/search?q=availability").json()
    assert {d["kind"] for d in matches} == {"notes", "scripts"}
    assert "availability-secret-2026" not in str(matches)


def test_ssh_access_paths_are_protected():
    from center.services import relative_path

    for name in ["authorized_keys", "path/authorized_keys", "sshd_config"]:
        with pytest.raises(ValueError):
            relative_path(name)


@pytest.mark.parametrize(
    "body",
    [
        {"nodes": [{}], "edges": []},
        {"nodes": "wrong", "edges": []},
        {"nodes": [{"id": "ok", "data": {"kind": "manual"}}], "edges": [{}]},
    ],
)
def test_invalid_workflow_upload_is_validation_error(captain, body):
    assert captain.post("/api/documents/workflows", json={"name": "bad", "body": body}).status_code == 400
