import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from center.config import Settings, save_settings
from center.network import Gate, ScopeError


class MockHandler(BaseHTTPRequestHandler):
    calls = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.calls.append((self.path, self.headers.get("Authorization")))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://192.0.2.99/secret")
            self.end_headers()
            return
        if self.path == "/score":
            payload = {"data": {"score": 123, "rank": 2}}
        elif self.path == "/health":
            payload = {"up": True}
        elif self.path == "/connection":
            payload = {"connected": True}
        else:
            self.send_response(404)
            self.end_headers()
            return
        encoded = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_POST(self):
        self.calls.append((self.path, self.headers.get("Authorization")))
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        encoded = json.dumps(
            {"data": {"verdict": "yes" if body.get("flag") == "LIVE-123" else "no"}}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


@pytest.fixture
def mock_server():
    MockHandler.calls = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=3)
    server.server_close()


def configure(client, server):
    url = f"http://127.0.0.1:{server.server_port}"
    client.post("/api/secrets", json={"name": "organizer-token", "value": "explicit-test-token"})
    cfg = client.get("/api/settings").json()
    from datetime import datetime, timezone

    from center.db import now

    cfg.update(
        clock_source="local",
        start=datetime.fromtimestamp(now() - 10, timezone.utc).isoformat(),
        end=datetime.fromtimestamp(now() + 3600, timezone.utc).isoformat(),
        allowed_cidrs=["127.0.0.1/32"],
        allowed_origins=[url],
        base_url=url,
        auth="bearer",
        token_secret="organizer-token",
        api_verified=True,
        docs_url="https://example.invalid/local-fixture-only",
        flag_pattern="LIVE-[0-9]{3}",
        requests_per_minute=120,
        endpoints={
            "connection": {"path": "/connection", "method": "GET"},
            "scoreboard": {"path": "/score", "method": "GET", "result_path": "data"},
            "submit": {
                "path": "/submit",
                "method": "POST",
                "result_path": "data.verdict",
                "accepted": ["yes"],
                "rejected": ["no"],
            },
        },
    )
    assert client.put("/api/settings", json=cfg).status_code == 200
    return url


def test_real_adapter_over_local_http(captain, mock_server):
    configure(captain, mock_server)
    assert captain.post("/api/api/test").json()["connected"]
    assert captain.post("/api/api/sync").json()["scoreboard"]
    assert captain.get("/api/dashboard").json()["scoreboard"]["score"] == 123
    captain.post("/api/flags", json={"values": ["LIVE-123", "LIVE-999"]})
    results = captain.post("/api/flags/submit").json()
    assert [r["status"] for r in results] == ["Accepted", "Rejected"]
    assert all(token == "Bearer explicit-test-token" for _, token in MockHandler.calls)
    assert len([p for p, _ in MockHandler.calls if p == "/submit"]) == 2
    assert captain.post("/api/flags/submit").json() == []


def test_redirect_never_followed(captain, mock_server):
    configure(captain, mock_server)
    cfg = captain.get("/api/settings").json()
    cfg["endpoints"]["connection"]["path"] = "/redirect"
    captain.put("/api/settings", json=cfg)
    r = captain.post("/api/api/test")
    assert r.status_code == 400
    assert len(MockHandler.calls) == 1
    assert MockHandler.calls[0][0] == "/redirect"


@pytest.mark.asyncio
async def test_global_rate_limit():
    local = Gate()
    cfg = Settings(requests_per_minute=1)
    await local.reserve(cfg)
    with pytest.raises(ScopeError):
        await local.reserve(cfg)


@pytest.mark.asyncio
@pytest.mark.parametrize("close_response,max_bytes", [(True, 64), (False, 64), (False, 8)])
async def test_tcp_exchange_collects_fragmented_reply_with_bounded_idle(client, close_response, max_bytes):
    release = asyncio.Event()
    completed = asyncio.Event()

    async def serve(reader, writer):
        try:
            writer.write(b"ready> ")
            await writer.drain()
            assert await reader.readline() == b"cat flag.txt\n"
            await asyncio.sleep(0.03)
            writer.write(b"LIVE-")
            await writer.drain()
            await asyncio.sleep(0.03)
            writer.write(b"123\n")
            await writer.drain()
            if not close_response:
                await release.wait()
        finally:
            writer.close()
            await writer.wait_closed()
            completed.set()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    save_settings(
        Settings(
            emergency=False,
            allowed_cidrs=["127.0.0.1/32"],
            allowed_tcp=[{"host": "127.0.0.1", "port": port, "purpose": "automation"}],
            timeout=2,
        )
    )
    local = Gate()
    try:
        async with asyncio.timeout(1.5):
            reply = await local.tcp_exchange("127.0.0.1", port, b"cat flag.txt\n", max_bytes)
        assert reply == b"ready> LIVE-123\n"[:max_bytes]
        assert not local.active
    finally:
        release.set()
        server.close()
        await server.wait_closed()
        await asyncio.wait_for(completed.wait(), 1)


def test_request_template_and_response_mapping(captain, mock_server):
    configure(captain, mock_server)
    cfg = captain.get("/api/settings").json()
    cfg["endpoints"]["submit"]["request_template"] = {"flag": "$flag", "mode": "fixture"}
    cfg["endpoints"]["scoreboard"]["field_map"] = {"score": "score", "rank": "rank"}
    assert captain.put("/api/settings", json=cfg).status_code == 200
    assert captain.post("/api/api/sync").json()["scoreboard"]
    captain.post("/api/flags", json={"values": ["LIVE-123"]})
    assert captain.post("/api/flags/submit").json()[0]["status"] == "Accepted"


def test_game_minute_limit_can_be_disabled_without_disabling_official_limit():
    import asyncio

    from center.config import Settings
    from center.network import BudgetExhausted, Gate

    async def exercise():
        cfg = Settings(requests_per_minute=0, official_requests_per_minute=1)
        gate = Gate()
        for _ in range(500):
            await gate.reserve(cfg)
        assert not gate.calls
        await gate.reserve(cfg, official=True)
        with pytest.raises(BudgetExhausted):
            await gate.reserve(cfg, official=True)

    asyncio.run(exercise())


def test_default_minute_quotas_are_off_for_both_request_classes():
    import asyncio

    from center.config import Settings
    from center.network import Gate

    async def exercise():
        cfg = Settings()
        assert cfg.requests_per_minute == cfg.official_requests_per_minute == 0
        gate = Gate()
        for _ in range(500):
            await gate.reserve(cfg)
        await gate.reserve(cfg, official=True)
        await gate.reserve(cfg, official=True)
        assert len(gate.api_calls) == 2

    asyncio.run(exercise())
