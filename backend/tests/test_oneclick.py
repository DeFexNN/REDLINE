import asyncio
import json
import threading

import pytest
from test_discovery import scan
from test_fleet import wait_until
from test_network import configure
from test_runner import image_available

from center import assessment, discovery
from center.config import save_settings, settings
from center.db import DB, Document
from center.network import BudgetExhausted
from center.runner import runner


def prepare(monkeypatch, game_server):
    monkeypatch.setattr(discovery, "TOP_TCP_PORTS", (game_server.server_port,))
    cfg = settings()
    cfg.flag_pattern = r"LIVE-\d+"
    save_settings(cfg)


def test_oneclick_collects_flags_without_enabling_submission(captain, game_server, monkeypatch):
    prepare(monkeypatch, game_server)
    job = scan(captain, "127.0.0.2", check_services=True)
    assert job["status"] == "Succeeded", job
    report = job["results"][0]["assessment"]
    assert report["status"] == "Complete" and report["flags_new"] == 1
    assert any(c["id"] == "no-script" for c in report["checks"])
    assert report["requests"] <= assessment.MAX_REQUESTS
    flags = captain.get("/api/flags").json()
    assert len(flags) == 1 and flags[0]["attempts"] == 0
    assert not settings().auto_submit and not settings().api_verified
    assert "LIVE-123" not in json.dumps(job)
    rid = report["run_id"]
    public = captain.get(f"/api/runs/{rid}").json()
    assert public["status"] == "Succeeded"
    assert "LIVE-123" not in public["output"]
    original = captain.get(f"/api/grep-helper/runs/{rid}/stdout").json()
    assert "LIVE-123" in original["output"] and "GET /" in original["output"]
    assert len(captain.get("/api/flags").json()) == 1
    assert not runner.external_tasks


def test_oneclick_submits_once_when_submission_is_already_enabled(
    captain, game_server, mock_server, monkeypatch
):
    configure(captain, mock_server)
    prepare(monkeypatch, game_server)
    cfg = settings()
    cfg.auto_submit = True
    save_settings(cfg)
    job = scan(captain, "127.0.0.2", check_services=True)
    assert job["results"][0]["assessment"]["flags_new"] == 1
    flags = wait_until(
        captain,
        lambda: (lambda f: f if f and f[0]["status"] == "Accepted" else None)(
            captain.get("/api/flags").json()
        ),
    )
    assert len(flags) == 1 and flags[0]["attempts"] == 1
    assert sum(path == "/submit" for path, _ in mock_server.RequestHandlerClass.calls) == 1


@pytest.mark.parametrize("emergency", [False, True])
def test_stop_interrupts_checks_after_scan(captain, game_server, monkeypatch, emergency):
    prepare(monkeypatch, game_server)
    entered, stopped = threading.Event(), threading.Event()

    async def slow(*args, **kwargs):
        entered.set()
        try:
            await asyncio.sleep(60)
        finally:
            stopped.set()

    monkeypatch.setattr(assessment, "assess", slow)
    reply = captain.post("/api/preparation/network/scan", json={"scope": "127.0.0.2", "check_services": True})
    jid = reply.json()["job_id"]
    assert entered.wait(5)
    url = "/api/emergency" if emergency else f"/api/preparation/network/scans/{jid}/cancel"
    assert captain.post(url).status_code == 200
    assert stopped.is_set() and not runner.external_tasks and not discovery.tasks
    job = captain.get("/api/preparation/network/scans").json()[0]["body"]
    assert job["status"] == "Cancelled" and job["applied"]


def test_budget_limit_is_visible(captain, game_server, monkeypatch):
    prepare(monkeypatch, game_server)

    async def exhausted(*args, **kwargs):
        raise BudgetExhausted(10)

    monkeypatch.setattr(assessment.Probe, "http", exhausted)
    job = scan(captain, "127.0.0.2", check_services=True)
    assert job["results"][0]["assessment"]["status"] == "BudgetLimited"
    assert not runner.external_tasks


def test_existing_target_becoming_own_service_is_not_checked(captain, game_server, monkeypatch):
    prepare(monkeypatch, game_server)
    scan(captain, "127.0.0.2")
    with DB.begin() as db:
        db.add(
            Document(
                kind="services", name="ours", body={"url": f"http://127.0.0.2:{game_server.server_port}"}
            )
        )
    game_server.calls.clear()
    job = scan(captain, "127.0.0.2", check_services=True)
    assert job["results"][0]["assessment"]["status"] == "Unsupported"
    assert set(game_server.calls) <= {"/"}
    assert captain.get("/api/flags").json() == []


def test_checks_require_flag_and_script_permissions(captain, monkeypatch):
    monkeypatch.setattr(discovery, "allowed", lambda user, permission: permission != "flags")
    result = captain.post(
        "/api/preparation/network/scan", json={"scope": "127.0.0.2", "check_services": True}
    )
    assert result.status_code == 403
    assert not discovery.tasks


def test_rescan_repairs_old_target_service_after_settings_reset(captain, game_server, monkeypatch):
    prepare(monkeypatch, game_server)
    scan(captain, "127.0.0.2")
    with DB.begin() as db:
        from sqlalchemy import select

        target = db.scalar(select(Document).where(Document.kind == "targets"))
        target.body = {**target.body, "service": "old-name", "team": "Keep my name"}
    job = scan(captain, "127.0.0.2", check_services=True)
    assert job["results"][0]["assessment"]["status"] == "Complete", job
    assert captain.get("/api/automation/targets").json()[0]["body"]["team"] == "Keep my name"


@pytest.mark.skipif(not image_available("python"), reason="Python worker unavailable")
@pytest.mark.parametrize("finds_flag", [True, False])
def test_oneclick_runs_only_unchanged_bound_script(captain, game_server, monkeypatch, finds_flag):
    prepare(monkeypatch, game_server)
    scan(captain, "127.0.0.2")
    target = captain.get("/api/automation/targets").json()[0]
    script = captain.post(
        "/api/preparation/instantiate",
        json={
            "target_id": target["id"],
            "template_id": "http-response",
            "path": "/known-path",
        },
    ).json()
    if not finds_flag:
        with DB.begin() as db:
            doc = db.get(Document, script["id"])
            body = dict(doc.body)
            body["files"] = {
                **body["files"],
                "main.py": body["files"]["main.py"].replace(
                    "print(text, flush=True)", "print('access-ok', flush=True)"
                ),
            }
            doc.body = body
    binding = captain.post(
        "/api/preparation/bindings",
        json={
            "script_id": script["id"],
            "product": "nginx",
            "version": "1.24.0",
            "protocol": "http",
            "success_pattern": "" if finds_flag else "access-ok",
        },
    )
    assert binding.status_code == 200, binding.text

    async def no_builtin(*args):
        pass

    monkeypatch.setattr(assessment, "builtin_checks", no_builtin)
    monkeypatch.setattr("center.webmap.crawl", no_builtin)
    job = scan(captain, "127.0.0.2", check_services=True)
    assert job["results"][0]["assessment"]["checks"], json.dumps(job, ensure_ascii=False)
    check = job["results"][0]["assessment"]["checks"][0]
    assert check["state"] == "Confirmed", job
    assert check["flags_new"] == int(finds_flag) and "/known-path" in game_server.calls
    flags = captain.get("/api/flags").json()
    assert len(flags) == int(finds_flag) and all(f["attempts"] == 0 for f in flags)
    reply = captain.get(f"/api/grep-helper/runs/{check['run_id']}/stdout")
    assert reply.status_code == 200 and reply.headers["cache-control"] == "no-store"
    assert ("LIVE-123" if finds_flag else "access-ok") in reply.json()["output"]
    assert not runner.tasks
    with DB.begin() as db:
        doc = db.get(Document, script["id"])
        doc.body = {**doc.body, "changed": True}
    before = game_server.calls.count("/known-path")
    job = scan(captain, "127.0.0.2", check_services=True)
    assert job["results"][0]["assessment"]["checks"][0]["state"] == "Skipped"
    assert game_server.calls.count("/known-path") == before


@pytest.mark.asyncio
async def test_filtered_initial_ports_do_not_hide_later_service(monkeypatch):
    inventory = discovery.Inventory(["192.0.2.10", "192.0.2.11"], [], ports=(1, 2, 3, 4, 5, 6, 8080))
    seen = []

    async def fake(host, port):
        seen.append((host, port))
        inventory.completed += 1

    async def no_identification():
        pass

    monkeypatch.setattr(inventory, "probe", fake)
    monkeypatch.setattr(inventory, "identify_bounded", no_identification)
    await inventory.run()
    assert len(seen) == inventory.total == 14
    assert ("192.0.2.10", 8080) in seen and ("192.0.2.11", 8080) in seen


def test_bounded_reply_never_exposes_a_truncated_private_key(captain):
    probe = assessment.Probe(1)
    probe.capture("GET / — HTTP 200", b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + b"PRIVATE_MATERIAL" * 3000)
    assert "PRIVATE_MATERIAL" not in probe.captured
    assert "[PRIVATE KEY REDACTED]" in probe.captured
    assert len(probe.captured) <= 131072


def test_each_method_has_its_own_reply_and_editable_scoped_script(captain, game_server, monkeypatch):
    prepare(monkeypatch, game_server)
    job = scan(captain, "127.0.0.2", check_services=True)
    checks = job["results"][0]["assessment"]["checks"]
    method = next(c for c in checks if c["id"] == "flag:/flag")
    rid = method["method_run_id"]
    reply = captain.get(f"/api/grep-helper/runs/{rid}/stdout").json()["output"]
    assert "GET http://127.0.0.2:" in reply and "/flag — HTTP" in reply
    assert "GET /.git/config" not in reply
    before = list(game_server.calls)
    response = captain.post(f"/api/preparation/methods/{rid}/script")
    assert response.status_code == 200, response.text
    script = response.json()
    compile(script["body"]["files"]["main.py"], "main.py", "exec")
    assert "127.0.0.2" in script["body"]["code"] and "/flag" in script["body"]["code"]
    assert game_server.calls == before  # preparing a script sends no requests
    cfg = settings()
    cfg.protected_cidrs = ["127.0.0.2/32"]
    save_settings(cfg)
    assert captain.post(f"/api/preparation/methods/{rid}/script").status_code >= 400


@pytest.mark.skipif(not image_available("python"), reason="Python worker unavailable")
def test_manual_method_replay_runs_with_default_options_without_official_clock(
    captain, game_server, monkeypatch
):
    from test_runner import wait_run

    prepare(monkeypatch, game_server)
    job = scan(captain, "127.0.0.2", check_services=True)
    method = next(c for c in job["results"][0]["assessment"]["checks"] if c["id"] == "flag:/flag")
    script = captain.post(f"/api/preparation/methods/{method['method_run_id']}/script").json()
    for options in ({}, {"network_enabled": False}):
        response = captain.post(f"/api/scripts/{script['id']}/run", json=options)
        assert response.status_code == 200, response.text
        run = wait_run(captain, response.json()["id"])
        assert run["status"] == "Succeeded", run
        assert "HTTP 200" in run["output"] and "RequestDenied" not in run["error"]
    assert not settings().auto_submit and not settings().api_verified
    cfg = settings()
    cfg.protected_cidrs = ["127.0.0.2/32"]
    save_settings(cfg)
    assert captain.post(f"/api/scripts/{script['id']}/run", json={}).status_code >= 400
