import json

import pytest
import yaml
from test_discovery import scan
from test_oneclick import prepare

from center import auto_checks
from center.network import NetworkResult

TEMPLATE = {
    "id": "nginx-test",
    "info": {"name": "nginx test", "tags": "exposure"},
    "http": [
        {
            "method": "GET",
            "path": ["{{BaseURL}}/known-check"],
            "matchers-condition": "and",
            "matchers": [{"type": "word", "words": ["LIVE-123"]}, {"type": "status", "status": [200]}],
        }
    ],
}


def template():
    return json.loads(json.dumps(TEMPLATE))


@pytest.mark.parametrize(
    "change",
    [
        {"method": "POST"},
        {"path": ["https://example.invalid/"]},
        {"path": ["{{BaseURL}}/../root"]},
        {"path": ["{{BaseURL}}//evil"]},
        {"path": ["{{BaseURL}}/reset"]},
        {"path": ["{{BaseURL}}/?cmd=id"]},
        {"path": ["{{BaseURL}}/%2e%2e/root"]},
        {"headers": {"Authorization": "Bearer x"}},
        {"raw": ["GET / HTTP/1.0"]},
        {"redirects": True},
        {"matchers": [{"type": "dsl", "dsl": ["true"]}]},
        {"matchers": [{"type": "status", "status": [200]}]},
    ],
)
def test_unsupported_or_unsafe_templates_are_rejected(change):
    data = template()
    data["http"][0].update(change)
    with pytest.raises(ValueError):
        auto_checks.compile_plan(yaml.safe_dump(data))


@pytest.mark.parametrize(
    "text",
    [
        '!!python/object/apply:os.system ["touch /tmp/not-allowed"]',
        "a: &a [*a]",
        "[" * 30 + "0" + "]" * 30,
        "x: y\n" * 15000,
    ],
)
def test_yaml_cannot_execute_code_or_expand_aliases(text):
    with pytest.raises(ValueError):
        auto_checks.compile_plan(text)


def test_matching_requires_evidence_and_respects_status():
    plan = auto_checks.compile_plan(yaml.safe_dump(template()))
    assert auto_checks.matched(plan, NetworkResult(200, b"LIVE-123", {}))
    assert not auto_checks.matched(plan, NetworkResult(404, b"LIVE-123", {}))
    assert not auto_checks.matched(plan, NetworkResult(200, b"generic success page", {}))
    data = template()
    data["http"][0]["matchers-condition"] = "or"
    plan = auto_checks.compile_plan(yaml.safe_dump(data))
    assert not auto_checks.matched(plan, NetworkResult(200, b"generic success page", {}))


def test_oneclick_fills_actual_target_and_keeps_response(captain, game_server, monkeypatch):
    prepare(monkeypatch, game_server)
    entry = {
        "id": "nuclei:test",
        "title": "nginx test",
        "kind": "template",
        "source": "nuclei",
        "restricted": 0,
    }
    plan = auto_checks.compile_plan(yaml.safe_dump(template()))
    monkeypatch.setattr(auto_checks, "select", lambda *args: ([{"entry": entry, "plan": plan}], []))
    job = scan(captain, "127.0.0.2", check_services=True)
    result = job["results"][0]["assessment"]
    check = next(c for c in result["checks"] if c["id"] == "library:nuclei:test")
    assert check["state"] == "Matched", job
    assert result["library_auto"]["tested"] == 1
    assert game_server.calls.count("/known-check") == 1
    response = captain.get(f"/api/grep-helper/runs/{check['run_id']}/stdout").json()["output"]
    assert f"http://127.0.0.2:{game_server.server_port}/known-check" in response
    assert "LIVE-123" in response
    assert "LIVE-123" not in captain.get(f"/api/runs/{check['run_id']}").json()["output"]
    flags = captain.get("/api/flags").json()
    assert len(flags) == 1 and flags[0]["attempts"] == 0


def test_root_observation_is_reused_without_extra_get(captain, game_server, monkeypatch):
    prepare(monkeypatch, game_server)
    data = template()
    data["http"][0]["path"] = ["{{BaseURL}}/"]
    plan = auto_checks.compile_plan(yaml.safe_dump(data))
    entry = {"id": "nuclei:cached", "title": "nginx cached", "kind": "template"}
    monkeypatch.setattr(auto_checks, "select", lambda *args: ([{"entry": entry, "plan": plan}], []))
    job = scan(captain, "127.0.0.2", check_services=True)
    assert game_server.calls.count("/") == 2  # fingerprint plus initial assessment GET
    result = next(c for c in job["results"][0]["assessment"]["checks"] if c["id"] == "library:nuclei:cached")
    text = captain.get(f"/api/grep-helper/runs/{result['run_id']}/stdout").json()["output"]
    assert json.loads(text)["reused"] is True


def test_saved_response_masks_credentials_but_keeps_flags_for_authorized_view(captain):
    from center.config import save_settings, settings
    from center.redaction import redact

    cfg = settings()
    cfg.flag_pattern = r"LIVE-\d+"
    save_settings(cfg)
    answer = redact("LIVE-123 password=do-not-show", flags=False)
    assert "LIVE-123" in answer and "do-not-show" not in answer
    assert "LIVE-123" not in redact("LIVE-123 password=do-not-show")


def test_stop_cancels_in_progress_library_check(captain, game_server, monkeypatch):
    import asyncio
    import threading

    from center.assessment import Probe
    from center.runner import runner

    prepare(monkeypatch, game_server)
    entered = threading.Event()
    plan = auto_checks.compile_plan(yaml.safe_dump(template()))
    entry = {"id": "nuclei:slow", "title": "nginx slow", "kind": "template"}
    monkeypatch.setattr(auto_checks, "select", lambda *args: ([{"entry": entry, "plan": plan}], []))

    cached = Probe.cached_http

    async def slow(self, path):
        if path == "/known-check":
            entered.set()
            await asyncio.sleep(60)
        return await cached(self, path)

    monkeypatch.setattr(Probe, "cached_http", slow)
    reply = captain.post("/api/preparation/network/scan", json={"scope": "127.0.0.2", "check_services": True})
    jid = reply.json()["job_id"]
    assert entered.wait(5)
    assert captain.post(f"/api/preparation/network/scans/{jid}/cancel").status_code == 200
    assert captain.get("/api/runs").json()[0]["status"] == "Cancelled"
    assert not runner.external_tasks


def test_selection_does_not_stop_at_three_compatible_templates(monkeypatch):
    entries = [
        {"id": f"nuclei:{i}", "title": f"nginx check {i}", "kind": "template", "restricted": 0}
        for i in range(8)
    ]
    monkeypatch.setattr(auto_checks.library, "search", lambda *a, **k: {"items": entries, "total": 8})
    monkeypatch.setattr(
        auto_checks.library, "read", lambda entry: {"text": yaml.safe_dump(template()), "truncated": False}
    )
    plans, skipped = auto_checks.select("nginx")
    assert len(plans) == 8 and not skipped


def test_all_matching_checks_respect_budget_and_next_scan_prioritizes_remainder(
    captain, game_server, monkeypatch
):
    prepare(monkeypatch, game_server)
    from center.config import save_settings, settings

    cfg = settings()
    cfg.requests_per_minute = 0
    save_settings(cfg)
    plans = []
    for i in range(80):
        data = template()
        data["http"][0]["path"] = [f"{{{{BaseURL}}}}/check-{i}"]
        plans.append(
            {
                "entry": {"id": f"nuclei:batch-{i}", "title": f"nginx {i}"},
                "plan": auto_checks.compile_plan(yaml.safe_dump(data)),
            }
        )
    monkeypatch.setattr(auto_checks, "select", lambda *a: (plans, []))
    first = scan(captain, "127.0.0.2", check_services=True)["results"][0]["assessment"]
    assert first["requests"] <= 64 and first["library_auto"]["eligible"] == 80
    assert first["library_auto"]["tested"] > 3 and first["library_auto"]["deferred"] > 0
    before = set(first["library_auto"]["completed"])
    second = scan(captain, "127.0.0.2", check_services=True)["results"][0]["assessment"]
    assert set(second["library_auto"]["completed"]) > before
    assert second["requests"] <= 64


def test_cached_templates_still_match_when_network_request_budget_is_spent(captain, game_server, monkeypatch):
    import asyncio

    from center.assessment import Probe, check

    prepare(monkeypatch, game_server)
    scan(captain, "127.0.0.2")
    target = captain.get("/api/automation/targets").json()[0]
    probe = Probe(target["id"])
    probe.requests = 64
    probe.observations["/"] = NetworkResult(200, b"LIVE-123", {})
    data = template()
    data["http"][0]["path"] = ["{{BaseURL}}/"]
    entry = {"id": "nuclei:cached-at-ceiling", "title": "nginx cached"}
    monkeypatch.setattr(
        auto_checks,
        "select",
        lambda *a: ([{"entry": entry, "plan": auto_checks.compile_plan(yaml.safe_dump(data))}], []),
    )
    result = asyncio.run(
        auto_checks.run_checks(probe, {"protocol": "http", "product": "nginx"}, lambda value: None, check, 0)
    )
    assert result["tested"] == 1 and probe.requests == 64
