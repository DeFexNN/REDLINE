import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import select
from test_network import configure
from test_runner import create_script, image_available, wait_run

from center.competition import record_round
from center.config import clock, save_settings, settings
from center.db import DB, Document, now
from center.network import BudgetExhausted, ScopeError, validate_address, validate_url


def active_local_clock(client):
    cfg = client.get("/api/settings").json()
    cfg.update(
        start=datetime.fromtimestamp(now() - 60, timezone.utc).isoformat(),
        end=datetime.fromtimestamp(now() + 3600, timezone.utc).isoformat(),
        round_seconds=300,
        clock_source="local",
    )
    assert client.put("/api/settings", json=cfg).status_code == 200
    return cfg


def test_competition_policy_cannot_enable_llm(captain):
    assert captain.get("/api/competition/policy").json()["ai_allowed"] is False
    cfg = captain.get("/api/settings").json()
    cfg["ai_enabled"] = True
    assert captain.put("/api/settings", json=cfg).status_code == 422
    assert captain.post("/api/assistant", json={"prompt": "No external calls"}).status_code == 403
    assert captain.post("/api/competition/activate").status_code == 409


def test_exact_key_prefix_is_not_silently_normalized(captain):
    invalid = ("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "A" * 80)[:64]
    assert len(invalid) == 64
    result = captain.post("/api/competition/token", json={"value": invalid})
    assert result.status_code == 422
    assert invalid not in captain.get("/api/events").text
    for bad in ("A" * 63, "A" * 65, "A" * 63 + " ", "A" * 63 + "ї"):
        assert captain.post("/api/competition/token", json={"value": bad}).status_code == 422
    for extra in ({}, {"format_confirmed": False}, {"format_confirmed": True}):
        result = captain.post("/api/competition/token", json={"value": "A" * 64, **extra})
        assert result.status_code == 200, result.text
        assert result.json()["stored"]
    assert "A" * 64 not in captain.get("/api/secrets").text


def test_same_round_flags_expire_at_next_round(captain):
    active_local_clock(captain)
    cfg = settings()
    cfg.flag_pattern = "TEST-[0-9]+"
    save_settings(cfg)
    captain.post("/api/flags", json={"values": ["TEST-1", "TEST-2", "TEST-3"]})
    cfg.start = datetime.fromtimestamp(
        datetime.fromisoformat(cfg.start).timestamp() - 300, timezone.utc
    ).isoformat()
    save_settings(cfg)
    from center.flags import expire_new

    expire_new()
    flags = captain.get("/api/flags").json()
    assert len(flags) == 3 and all(f["status"] == "Expired" and f["attempts"] == 0 for f in flags)
    assert captain.post("/api/flags/submit").json() == []


def test_local_budget_does_not_destroy_unsent_flags(captain, monkeypatch):
    cfg = active_local_clock(captain)
    cfg["flag_pattern"] = "TEST-[0-9]+"
    cfg["endpoints"] = {"submit": {"path": "/unused-local-fixture", "method": "POST"}}
    captain.put("/api/settings", json=cfg)
    captain.post("/api/flags", json={"values": ["TEST-1"]})
    count = []

    async def refused(*args, **kwargs):
        count.append(1)
        raise BudgetExhausted(10)

    monkeypatch.setattr("center.flags.official_request", refused)
    assert captain.post("/api/flags/submit").json()[0]["status"] == "New"
    flag = captain.get("/api/flags").json()[0]
    assert flag["attempts"] == 0 and flag["next_attempt"] > now()
    assert captain.post("/api/flags/submit").json() == []
    assert len(count) == 1


def test_stale_round_holds_dispatch_and_relabels_only_current_receipts(captain):
    cfg = active_local_clock(captain)
    cfg.update(clock_source="official", flag_pattern="TEST-[0-9]+")
    captain.put("/api/settings", json=cfg)
    assert clock()["stale"]
    captain.post("/api/flags", json={"values": ["TEST-1"]})
    assert captain.get("/api/flags").json()[0]["round"] == -1
    assert captain.post("/api/flags/submit").json() == []
    current = now()
    record_round(
        {"round": 7, "server_time": current, "starts_at": current - 60, "ends_at": current + 240}, settings()
    )
    assert clock()["round"] == 7 and not clock()["stale"]
    # A new configuration archives the old authority rather than reusing its freshness.
    with DB.begin() as db:
        doc = db.scalar(select(Document).where(Document.kind == "official-round"))
        doc.body = {**doc.body, "received": now() - 100}
    assert clock()["stale"]


def test_organizer_api_is_not_game_scope(captain, mock_server):
    configure(captain, mock_server)
    cfg = settings()
    url = cfg.base_url + "/health"
    with pytest.raises(ScopeError):
        validate_url(url, cfg)
    cfg.allowed_tcp = []
    from center.config import Address

    cfg.allowed_tcp = [Address(host="127.0.0.1", port=mock_server.server_port, purpose="automation")]
    with pytest.raises(ScopeError):
        validate_address("127.0.0.1", mock_server.server_port, "automation", cfg)


@pytest.mark.skipif(not image_available("python"), reason="Python worker image not installed")
def test_actual_offline_worker_scoped_sdk_http(captain, mock_server):
    cfg = active_local_clock(captain)
    url = f"http://127.0.0.1:{mock_server.server_port}"
    cfg.update(allowed_cidrs=["127.0.0.1/32"], allowed_origins=[url])
    captain.put("/api/settings", json=cfg)
    sdk = captain.get("/api/competition/sdk/python").json()["files"]
    code = f"""import adcc,os,socket
assert adcc.get_json({json.dumps(url + "/health")})['up']
try:
    adcc.http('GET','http://192.0.2.42:99/denied')
    raise AssertionError('out of scope request allowed')
except adcc.RequestDenied: pass
print(os.environ['ADCC_RPC_TOKEN'])
print('scoped-network-ok')
"""
    sid = create_script(captain, "", files={**sdk, "main.py": code}, entrypoint="main.py")
    rid = captain.post(f"/api/scripts/{sid}/run", json={"network_enabled": True, "timeout": 20}).json()["id"]
    run = wait_run(captain, rid, 25)
    assert run["status"] == "Succeeded", run["error"]
    assert "scoped-network-ok" in run["output"] and "[REDACTED]" in run["output"]
    from center.bridge import bridge

    assert not bridge.capabilities
    assert [path for path, _ in mock_server.RequestHandlerClass.calls] == ["/health"]


@pytest.mark.skipif(not image_available("javascript"), reason="JavaScript worker image not installed")
def test_actual_javascript_scoped_sdk(captain, mock_server):
    cfg = active_local_clock(captain)
    url = f"http://127.0.0.1:{mock_server.server_port}"
    cfg.update(allowed_cidrs=["127.0.0.1/32"], allowed_origins=[url])
    captain.put("/api/settings", json=cfg)
    sdk = captain.get("/api/competition/sdk/javascript").json()["files"]
    code = f'import {{http}} from "./adcc.mjs";\nconst result=await http("GET",{json.dumps(url + "/health")});if(!JSON.parse(result.body).up)throw Error("bad response");console.log("javascript-scoped-ok");'
    sid = create_script(
        captain, "", language="javascript", files={**sdk, "main.mjs": code}, entrypoint="main.mjs"
    )
    rid = captain.post(f"/api/scripts/{sid}/run", json={"network_enabled": True, "timeout": 20}).json()["id"]
    run = wait_run(captain, rid, 25)
    assert run["status"] == "Succeeded", run["error"]
    assert "javascript-scoped-ok" in run["output"]


@pytest.mark.skipif(not image_available("go"), reason="Go worker image not installed")
def test_actual_go_scoped_sdk(captain, mock_server):
    cfg = active_local_clock(captain)
    url = f"http://127.0.0.1:{mock_server.server_port}"
    cfg.update(allowed_cidrs=["127.0.0.1/32"], allowed_origins=[url])
    captain.put("/api/settings", json=cfg)
    sdk = captain.get("/api/competition/sdk/go").json()["files"]
    code = f'package main\nimport "fmt"\nfunc main(){{status,body,err:=adccHTTP("GET",{json.dumps(url + "/health")},nil);if err!=nil{{panic(err)}};if status!=200||len(body)==0{{panic("bad response")}};fmt.Println("go-scoped-ok")}}'
    sid = create_script(captain, "", language="go", files={**sdk, "main.go": code}, entrypoint="main.go")
    rid = captain.post(
        f"/api/scripts/{sid}/run", json={"network_enabled": True, "timeout": 120, "memory_mb": 512, "cpus": 1}
    ).json()["id"]
    run = wait_run(captain, rid, 125)
    assert run["status"] == "Succeeded", run["error"]
    assert "go-scoped-ok" in run["output"]


def test_setup_without_confirmations_still_requires_valid_round_for_activation(captain):
    body = {
        "round_url": "http://127.0.0.2:9000/published-round",
        "submit_url": "http://127.0.0.2:9000/published-submit",
        "game_cidrs": ["127.0.0.1/32"],
        "game_origins": ["http://127.0.0.1:8001"],
        "flag_pattern": "FLAG-[0-9]+",
        "accepted": ["accepted"],
        "rejected": ["rejected"],
    }
    assert captain.post("/api/competition/configure", json=body).status_code == 200
    assert (
        captain.post(
            "/api/competition/configure",
            json={
                **body,
                "documentation_confirmed": False,
                "scope_confirmed": False,
            },
        ).status_code
        == 200
    )  # Older clients' checkbox fields no longer gate saving.
    cfg = captain.get("/api/settings").json()
    assert not cfg["auto_submit"] and cfg["clock_source"] == "official"
    assert cfg["allowed_cidrs"] == ["127.0.0.1/32"] and cfg["official_cidrs"] == ["127.0.0.2/32"]
    assert captain.post("/api/competition/activate").status_code == 409
    captain.post("/api/competition/token", json={"value": "B" * 64})
    current = now()
    record_round(
        {"round": 1, "server_time": current, "starts_at": current - 10, "ends_at": current + 290}, settings()
    )
    report = captain.get("/api/competition/readiness").json()
    assert report["queue_ready"], report
    assert captain.post("/api/competition/activate").status_code == 200
    assert captain.get("/api/settings").json()["auto_submit"]


def test_api_lookup_without_confirmation_keeps_url_validation(captain):
    result = captain.post(
        "/api/competition/resolve-api",
        json={
            "urls": ["http://127.0.0.2:9000/round", "http://127.0.0.2:9000/submit"],
        },
    )
    assert result.status_code == 200, result.text
    assert result.json()["cidrs"] == ["127.0.0.2/32"]
    assert result.json()["requests_to_api"] == 0
    for url in ("ftp://127.0.0.2/file", "http://user:pass@127.0.0.2/api", "http://127.0.0.2/api#bad"):
        assert captain.post("/api/competition/resolve-api", json={"urls": [url]}).status_code == 400
    assert not settings().api_verified
