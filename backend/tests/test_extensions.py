import time

import pytest
from test_runner import image_available, wait_run

from center.redaction import redact


def test_builtin_role_cannot_be_overridden_via_import(captain):
    data = {
        "format": "adcc/v1",
        "kind": "roles",
        "documents": [{"name": "Captain", "body": {"permissions": ["read"]}}],
    }
    assert captain.post("/api/import/roles", json=data).status_code == 400


def test_workflow_capability_gate(captain):
    d = captain.post(
        "/api/documents/workflows",
        json={
            "name": "privileged",
            "body": {"nodes": [{"id": "x", "data": {"kind": "backup"}}], "edges": []},
        },
    ).json()
    captain.post(
        "/api/users", json={"name": "developer", "password": "long-developer-password", "role": "Developer"}
    )
    captain.post("/api/logout")
    captain.post("/api/login", json={"name": "developer", "password": "long-developer-password"})
    assert captain.post(f"/api/workflows/{d['id']}/run").status_code == 400


def test_condition_handles_and_normal_handles(captain):
    d = captain.post(
        "/api/documents/workflows",
        json={
            "name": "branches",
            "body": {
                "nodes": [
                    {"id": "a", "data": {"kind": "manual", "input": {"status": "ok"}}},
                    {"id": "b", "data": {"kind": "condition", "field": "status", "equals": "ok"}},
                    {"id": "c", "data": {"kind": "log"}},
                    {"id": "d", "data": {"kind": "log"}},
                ],
                "edges": [
                    {"source": "a", "target": "b", "sourceHandle": "true"},
                    {"source": "b", "target": "c", "sourceHandle": "true"},
                    {"source": "b", "target": "d", "sourceHandle": "false"},
                ],
            },
        },
    ).json()
    captain.post(f"/api/workflows/{d['id']}/run")
    for _ in range(30):
        execution = captain.get("/api/executions").json()[0]
        if execution["body"]["status"] != "Running":
            break
        time.sleep(0.05)
    statuses = {s["node"]: s["status"] for s in execution["body"]["steps"]}
    assert execution["body"]["status"] == "Succeeded"
    assert statuses == {"a": "Succeeded", "b": "Succeeded", "c": "Succeeded", "d": "Skipped"}


def test_remote_requires_scope_before_connection(captain):
    service = captain.post(
        "/api/documents/services",
        json={"name": "own", "body": {"ssh": {"host": "192.0.2.1", "username": "test", "port": 22}}},
    ).json()
    r = captain.post(f"/api/services/{service['id']}/admin", json={"operation": "telemetry"})
    assert r.status_code == 400
    assert "scope" in r.text.lower()
    assert (
        captain.post(f"/api/services/{service['id']}/admin", json={"operation": "restart"}).status_code == 409
    )


def test_redaction_no_keys_tokens_flags(captain):
    captain.post("/api/secrets", json={"name": "actual-token", "value": "hidden-value-2026"})
    cfg = captain.get("/api/settings").json()
    cfg["flag_pattern"] = "FLAG-[0-9]{6}"
    captain.put("/api/settings", json=cfg)
    value = redact(
        "hidden-value-2026 password=hello token=abc Authorization: Bearer def FLAG-123456\n-----BEGIN PRIVATE KEY-----\ncontent\n-----END PRIVATE KEY-----"
    )
    for secret in ["hidden-value-2026", "hello", "Bearer def", "FLAG-123456", "\ncontent\n"]:
        assert secret not in value


def test_ai_disabled_and_no_automatic_actions(captain):
    assert captain.post("/api/assistant", json={"prompt": "Explain code"}).status_code == 403


@pytest.mark.skipif(not image_available("python"), reason="Python worker image not installed")
def test_patch_backup_apply_and_rollback(captain, own_ssh, mock_server):
    cfg = captain.get("/api/settings").json()
    cfg.update(
        allowed_cidrs=["127.0.0.1/32"],
        allowed_origins=[f"http://127.0.0.1:{mock_server.server_port}"],
        allowed_tcp=[{"host": "127.0.0.1", "port": own_ssh["port"], "purpose": "ssh"}],
    )
    assert captain.put("/api/settings", json=cfg).status_code == 200
    captain.post("/api/ssh-keys", json={"name": "own-key", "private_key": own_ssh["client_key"]})
    service = captain.post(
        "/api/documents/services",
        json={
            "name": "Own pinned SSH service",
            "body": {
                "url": f"http://127.0.0.1:{mock_server.server_port}/health",
                "source_root": "/srv/app",
                "ssh": {
                    "host": "127.0.0.1",
                    "port": own_ssh["port"],
                    "username": "operator",
                    "key_secret": "own-key",
                    "host_key": own_ssh["host_key"],
                },
                "integrity_paths": ["service.py"],
            },
        },
    ).json()
    sid = service["id"]
    original = captain.post(f"/api/services/{sid}/source", json={"path": "service.py"}).json()["content"]
    assert captain.post(f"/api/services/{sid}/source", json={"path": "../vault.key"}).status_code == 400
    patch = captain.post(
        "/api/documents/patches",
        json={
            "name": "healthy patch",
            "body": {
                "service_id": sid,
                "path": "service.py",
                "language": "python",
                "original": original,
                "modified": original + "\ndef hardened():\n    return True\n",
                "test_code": 'import service\nassert service.value == 42\nassert service.hardened()\nprint("regression-ok")',
                "status": "Proposed",
            },
        },
    ).json()
    pid = patch["id"]
    assert captain.post(f"/api/patches/{pid}/apply", json={"confirmed": True}).status_code == 409
    rid = captain.post(f"/api/patches/{pid}/test", json={"timeout": 20}).json()["run_id"]
    assert wait_run(captain, rid)["status"] == "Succeeded"
    assert captain.post(f"/api/patches/{pid}/apply", json={"confirmed": False}).status_code == 409
    r = captain.post(f"/api/patches/{pid}/apply", json={"confirmed": True})
    assert r.status_code == 200, r.text
    assert r.json()["health"]["state"] == "UP"
    changed = captain.post(f"/api/services/{sid}/source", json={"path": "service.py"}).json()["content"]
    assert "hardened" in changed
    changes = captain.post(f"/api/services/{sid}/integrity").json()
    assert changes[0]["changed"] is False
    assert captain.post(f"/api/patches/{pid}/rollback", json={"confirmed": True}).status_code == 200
    restored = captain.post(f"/api/services/{sid}/source", json={"path": "service.py"}).json()["content"]
    assert restored == original
    assert captain.post(f"/api/services/{sid}/integrity").json()[0]["changed"] is True


def test_comments(captain):
    task = captain.post("/api/documents/tasks", json={"name": "review", "body": {"status": "Todo"}}).json()
    assert (
        captain.post(f"/api/comments/tasks/{task['id']}", json={"text": "Please review"}).status_code == 200
    )
    assert captain.get(f"/api/comments/tasks/{task['id']}").json()[0]["body"]["text"] == "Please review"
