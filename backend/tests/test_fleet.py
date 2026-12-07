import json
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from test_competition import active_local_clock
from test_network import configure
from test_runner import image_available

from center.config import Settings, clock
from center.fleet import tick


@pytest.fixture
def game_server():
    class Handler(BaseHTTPRequestHandler):
        server_version = "nginx/1.24.0"
        sys_version = ""
        calls = []

        def log_message(self, *args):
            pass

        def do_GET(self):
            self.calls.append(self.path)
            body = json.dumps({"data": {"flag": "LIVE-123"}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.2", 0), Handler)
    server.calls = Handler.calls
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=3)
    server.server_close()


def wait_until(client, predicate, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    pytest.fail("Automation condition not reached within budget")


def setup_game(captain, game_server, mock_server=None):
    if mock_server:
        configure(captain, mock_server)
    cfg = active_local_clock(captain)
    cfg.update(
        allowed_cidrs=["127.0.0.2/32"],
        allowed_origins=[],
        game_services=[{"name": "web", "protocol": "http", "port": game_server.server_port}],
        official_cidrs=["127.0.0.1/32"] if mock_server else [],
        official_origins=[cfg["base_url"]] if mock_server else [],
    )
    assert captain.put("/api/settings", json=cfg).status_code == 200
    assert (
        captain.post(
            "/api/automation/targets",
            json={"targets": [{"team": "local-test", "host": "127.0.0.2", "service": "web"}]},
        ).status_code
        == 200
    )
    return captain.get("/api/automation/targets").json()[0]


@pytest.mark.skipif(not image_available("python"), reason="Worker unavailable")
def test_scoped_campaign_runs_once_and_submits_automatically(captain, game_server, mock_server):
    target = setup_game(captain, game_server, mock_server)
    script = captain.post(
        "/api/preparation/instantiate",
        json={
            "target_id": target["id"],
            "template_id": "json-field",
            "path": "/item?id=7",
            "json_field": "data.flag",
        },
    ).json()
    campaign = captain.post(
        "/api/automation/campaigns",
        json={"name": "Reviewed HTTP collector", "script_id": script["id"], "service": "web", "timeout": 15},
    ).json()
    assert not campaign["body"]["enabled"]
    cfg = captain.get("/api/settings").json()
    cfg["auto_submit"] = True
    assert captain.put("/api/settings", json=cfg).status_code == 200
    assert (
        captain.post(
            f"/api/automation/campaigns/{campaign['id']}/approve", json={"confirmed": True}
        ).status_code
        == 200
    )
    wait_until(captain, lambda: captain.get("/api/dashboard").json()["flags"].get("Accepted") == 1)
    jobs = wait_until(
        captain,
        lambda: (lambda j: j if j and j[0]["body"]["status"] == "Succeeded" else None)(
            captain.get("/api/automation/jobs").json()
        ),
    )
    tick()
    tick()
    assert len(jobs) == len(captain.get("/api/automation/jobs").json()) == 1
    assert game_server.calls == ["/item?id=7"]
    assert captain.get("/api/flags").json()[0]["attempts"] == 1


@pytest.mark.parametrize("change", ["code", "extractor"])
def test_source_change_invalidates_campaign_approval(captain, game_server, change):
    target = setup_game(captain, game_server)
    script = captain.post(
        "/api/preparation/instantiate", json={"target_id": target["id"], "template_id": "http-response"}
    ).json()
    campaign = captain.post(
        "/api/automation/campaigns",
        json={"name": "approval test", "script_id": script["id"], "service": "web"},
    ).json()
    assert (
        captain.post(
            f"/api/automation/campaigns/{campaign['id']}/approve", json={"confirmed": False}
        ).status_code
        == 409
    )
    captain.post(f"/api/automation/campaigns/{campaign['id']}/approve", json={"confirmed": True})
    body = script["body"]
    if change == "extractor":
        body["flag_extractor"] = r"(?<=flag=)LIVE-[0-9]{3}"
    else:
        body["files"]["main.py"] += "\n# changed\n"
    assert (
        captain.put(f"/api/documents/scripts/{script['id']}", json={**script, "body": body}).status_code
        == 200
    )
    tick()
    assert not captain.get("/api/automation/campaigns").json()[0]["body"]["enabled"]
    assert captain.get("/api/automation/jobs").json() == []


def test_target_import_has_no_probe_and_rejects_scope_escape(captain):
    cfg = captain.get("/api/settings").json()
    cfg.update(
        allowed_cidrs=["10.90.0.0/24"],
        game_services=[{"name": "web", "protocol": "http", "port": 8080}],
        protected_cidrs=["10.90.0.250/32"],
    )
    assert captain.put("/api/settings", json=cfg).status_code == 200
    valid = {"team": "declared team", "host": "10.90.0.2", "service": "web", "rank": 2}
    assert captain.post("/api/automation/targets", json={"targets": [valid]}).json() == {
        "imported": 1,
        "network_requests": 0,
    }
    for host in ["192.0.2.1", "10.90.0.250", "organizer.example"]:
        assert (
            captain.post("/api/automation/targets", json={"targets": [{**valid, "host": host}]}).status_code
            == 400
        )
    assert len(captain.get("/api/automation/targets").json()) == 1


def test_competition_has_83_five_minute_rounds():
    cfg = Settings()
    start = datetime.fromisoformat(cfg.start).timestamp()
    assert clock(cfg, start + 82 * 300)["round"] == 83
    assert clock(cfg, start + 83 * 300)["finished"]
