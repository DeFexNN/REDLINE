#!/usr/bin/env python3
"""Ephemeral integration fixtures on loopback. Never included in the application image."""

import json
import os
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))


class Official(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/published-round" or self.headers.get("Authorization") != "Bearer " + "X" * 64:
            self.send_error(403)
            return
        current = time.time()
        self.respond({"tick": 1, "now": current, "begin": current - 10, "finish": current + 290})

    def do_POST(self):
        if self.path != "/published-submit" or self.headers.get("Authorization") != "Bearer " + "X" * 64:
            self.send_error(403)
            return
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        self.respond(
            {
                "result": {
                    "verdict": "yes" if data.get("flag") in {"LIVE-123", "LIVE-789", "LIVE-456"} else "no"
                }
            }
        )

    def respond(self, data):
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Game(Official):
    server_version = "nginx/1.24.0"
    sys_version = ""

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if self.path != "/login" or data.get("password") != "service-password":
            self.send_error(403)
            return
        body = json.dumps({"data": {"id": 17, "token": "session-value"}}).encode()
        self.send_response(200)
        self.send_header("Set-Cookie", "sid=known-session; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/items/"):
            if (
                self.path != "/items/17"
                or self.headers.get("Cookie") != "sid=known-session"
                or self.headers.get("Authorization") != "Bearer session-value"
            ):
                self.send_error(403)
                return
            self.respond({"data": {"flag": "LIVE-456"}})
            return
        self.respond({"data": {"flag": "LIVE-123"}})


servers = [ThreadingHTTPServer(("127.0.0.1", 8878), Official), ThreadingHTTPServer(("127.0.0.2", 8879), Game)]
threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
for thread in threads:
    thread.start()
try:
    with tempfile.TemporaryDirectory(prefix="adcc-browser-tests-") as folder:
        os.environ["CENTER_DATA"] = folder
        os.environ["CENTER_ADMIN_PASSWORD"] = "e2e-password-only-2026"
        # UI scans stay within browser fixtures. The real top-1000 profile is
        # verified separately by backend tests and practice/verify.py's arena.
        from center import discovery

        discovery.TOP_TCP_PORTS = (8879, 18879)
        import uvicorn

        uvicorn.run("center.main:app", host="127.0.0.1", port=8877, ws_max_size=1048576, log_level="warning")
finally:
    for server in servers:
        server.shutdown()
        server.server_close()
    for thread in threads:
        thread.join(timeout=3)
