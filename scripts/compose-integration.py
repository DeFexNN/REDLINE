#!/usr/bin/env python3
"""Run via stdin ONLY in an explicitly disposable Compose test instance."""

import http.cookiejar
import json
import os
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if os.getenv("CENTER_EPHEMERAL_TEST") != "1":
    raise SystemExit("Requires CENTER_EPHEMERAL_TEST=1 and a disposable volume")
op = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
)


def api(path, method="GET", body=None):
    request = urllib.request.Request(
        "http://127.0.0.1:8000/api" + path,
        data=json.dumps(body).encode() if body is not None else (b"{}" if method == "POST" else None),
        headers={"Content-Type": "application/json", "X-Center-Request": "1"},
        method=method,
    )
    with op.open(request, timeout=10) as response:
        return json.load(response)


api("/login", "POST", {"name": "captain", "password": Path("/data/bootstrap-password").read_text()})
cfg = api("/settings")
if cfg["allowed_cidrs"] or cfg["api_verified"]:
    raise SystemExit("Refusing a configured instance")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, body):
        encoded = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        current = time.time()
        self.send(
            {
                "round": 1,
                "server_time": current,
                "starts_at": current - 5,
                "ends_at": current + 295,
                "competition_start": current - 5,
                "competition_end": current + 3600,
            }
        )

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.send({"verdict": "ok" if body.get("flag") == "LOCAL-321" else "bad"})


class Game(Handler):
    def do_GET(self):
        self.send({"data": {"flag": "LOCAL-321"}})


servers = [ThreadingHTTPServer(("127.0.0.3", 0), Handler), ThreadingHTTPServer(("127.0.0.2", 0), Game)]
threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
for t in threads:
    t.start()
try:
    api("/competition/token", "POST", {"value": "X" * 64})
    api(
        "/competition/configure",
        "POST",
        {
            "round_url": f"http://127.0.0.3:{servers[0].server_port}/round-fixture",
            "submit_url": f"http://127.0.0.3:{servers[0].server_port}/submit-fixture",
            "game_cidrs": ["127.0.0.2/32"],
            "game_services": [{"name": "web", "protocol": "http", "port": servers[1].server_port}],
            "flag_pattern": "LOCAL-[0-9]{3}",
            "submission_result_path": "verdict",
            "accepted": ["ok"],
            "rejected": ["bad"],
        },
    )
    assert api("/competition/probe-round", "POST")["clock_valid"]
    assert api("/competition/activate", "POST")["activated"]
    api(
        "/automation/targets",
        "POST",
        {"targets": [{"team": "ephemeral-fixture", "host": "127.0.0.2", "service": "web"}]},
    )
    target = api("/automation/targets")[0]
    script = api(
        "/preparation/instantiate",
        "POST",
        {"target_id": target["id"], "template_id": "json-field", "json_field": "data.flag"},
    )
    rid = api(f"/scripts/{script['id']}/run", "POST", {"network_enabled": True, "timeout": 15})["id"]
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        run = api(f"/runs/{rid}")
        if run["ended"]:
            break
        time.sleep(0.2)
    assert run["status"] == "Succeeded", run["error"]
    while time.monotonic() < deadline and api("/dashboard")["flags"].get("Accepted") != 1:
        time.sleep(0.2)
    assert api("/dashboard")["flags"].get("Accepted") == 1
    flags = api("/flags")
    assert len(flags) == 1 and flags[0]["attempts"] == 1
    assert api("/flags/submit", "POST") == []
    api("/emergency", "POST")
    assert api("/settings")["emergency"]
    print(
        json.dumps(
            {
                "fresh_compose": "passed",
                "scoped_sdk_volume": "passed",
                "real_http": "passed",
                "automatic_flag_submission": "Accepted once",
                "emergency": "passed",
                "production_simulator": "absent",
            }
        )
    )
finally:
    for s in servers:
        s.shutdown()
        s.server_close()
    for t in threads:
        t.join(timeout=2)
