import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select
from test_fleet import setup_game, wait_until
from test_native_scanners import available

from center.bridge import bridge
from center.db import DB, Document
from center.runner import runner
from center.scanner_auth import header_for, load, save

SECRET = "test-browser-cookie-a71"


@pytest.fixture
def auth_site():
    class Site(BaseHTTPRequestHandler):
        calls = []

        def log_message(self, *args):
            pass

        def reply(self, status, content, cookies=()):
            body = content.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            cookie = self.headers.get("Cookie", "")
            self.calls.append(("GET", self.path, cookie, self.headers.get("User-Agent", "")))
            if "session=" + SECRET in cookie:
                self.reply(
                    200,
                    f'<html><title>Signed in {SECRET}</title><a href="/account?item=1">Account</a></html>',
                )
            elif self.path == "/":
                self.reply(
                    200,
                    '<html><form method="POST" action="/register"><input name="login" value="local-test"><input name="password" value="fixture-only"></form><script>document.querySelector("form").requestSubmit()</script></html>',
                )
            else:
                self.reply(401, "Sign in first")

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.calls.append(
                ("POST", self.path, self.headers.get("Cookie", ""), self.headers.get("User-Agent", ""))
            )
            self.reply(
                200,
                '<html><script>location.href="/account"</script>registered</html>',
                [f"session={SECRET}; HttpOnly; Path=/", "csrf=fixture-csrf; SameSite=Lax; Path=/"],
            )

    server = ThreadingHTTPServer(("127.0.0.2", 0), Site)
    server.calls = Site.calls
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=3)
    server.server_close()


def test_manual_cookie_is_encrypted_and_exact_origin(captain, auth_site):
    setup_game(captain, auth_site)
    host, port = "127.0.0.2", auth_site.server_port
    response = captain.post(
        "/api/scanners/auth",
        json={"host": host, "port": port, "cookie": f"Cookie: session={SECRET}; csrf=fixture"},
    )
    assert response.status_code == 200, response.text
    origin = f"http://{host}:{port}"
    assert SECRET in header_for(origin, origin + "/account")
    assert header_for(origin, f"http://{host}:{port + 1}/") == ""
    assert header_for(origin, "http://192.0.2.99/") == ""
    assert header_for("http://127.0.0.2:80", "http://127.0.0.2/") == ""
    with DB() as db:
        document = db.scalar(select(Document).where(Document.kind == "scanner-auth"))
        assert SECRET not in json.dumps(document.body)
    status = captain.get(f"/api/scanners/auth?host={host}&port={port}")
    assert status.status_code == 200 and status.json()["count"] == 2
    assert SECRET not in status.text and "ciphertext" not in status.text
    assert captain.get("/api/documents/scanner-auth").status_code in (400, 403, 404)
    assert captain.delete(f"/api/scanners/auth?host={host}&port={port}").status_code == 200
    assert header_for(origin, origin + "/account") == ""


def test_cookie_paths_expiry_and_foreign_domains(captain, auth_site):
    setup_game(captain, auth_site)
    origin = f"http://127.0.0.2:{auth_site.server_port}"
    save(
        origin,
        [
            {"name": "private", "value": "path-value", "path": "/account"},
            {"name": "expired", "value": "past-value", "expires": 1},
            {"name": "secure", "value": "tls-only", "secure": True},
        ],
    )
    assert header_for(origin, origin + "/account/profile") == "private=path-value"
    assert header_for(origin, origin + "/accounting") == ""
    with pytest.raises(ValueError):
        save(origin, [{"name": "session", "value": SECRET, "domain": "192.0.2.9"}])
    bad = captain.post(
        "/api/scanners/auth",
        json={"host": "127.0.0.2", "port": auth_site.server_port, "cookie": "session=x\r\nX-Foo: injected"},
    )
    assert bad.status_code == 400


@pytest.mark.skipif(not available(), reason="Native tools image missing")
def test_native_tool_uses_cookie_without_exposing_it(captain, auth_site):
    setup_game(captain, auth_site)
    port = auth_site.server_port
    assert (
        captain.post(
            "/api/scanners/auth",
            json={"host": "127.0.0.2", "port": port, "cookie": f"session={SECRET}; visited=1"},
        ).status_code
        == 200
    )
    response = captain.post("/api/scanners/run", json={"host": "127.0.0.2", "port": port, "engine": "httpx"})
    rid = response.json()["run_id"]
    result = wait_until(
        captain,
        lambda: (
            r
            if (r := captain.get(f"/api/runs/{rid}").json())["status"] not in ("Queued", "Running")
            else None
        ),
    )
    assert result["status"] == "Succeeded", result
    assert any("session=" + SECRET in call[2] for call in auth_site.calls)
    assert SECRET not in result["output"] and SECRET not in result["error"]
    assert '"status_code":200' in result["output"].replace(" ", "")
    original = captain.get(f"/api/grep-helper/runs/{rid}/stdout").json()
    assert SECRET not in original["output"]
    wait_until(captain, lambda: not runner.tasks)


def browser_available():
    return (
        os.path.exists("/run/user/1000/wayland-1")
        and subprocess.run(
            ["docker", "image", "inspect", "adcc-worker-browser:local"], capture_output=True, timeout=10
        ).returncode
        == 0
    )


@pytest.mark.skipif(not browser_available(), reason="Visible browser image or Wayland missing")
def test_visible_fresh_browser_captures_httponly_cookie_and_starts_sqlmap(captain, auth_site, monkeypatch):
    monkeypatch.setenv("CENTER_BROWSER_WAYLAND_SOCKET", "/run/user/1000/wayland-1")
    monkeypatch.setenv("CENTER_BROWSER_UID", "1000")
    setup_game(captain, auth_site)
    port = auth_site.server_port
    origin = f"http://127.0.0.2:{port}"
    save(origin, [{"name": "old", "value": "must-not-import"}])
    response = captain.post("/api/scanners/auth/browser", json={"host": "127.0.0.2", "port": port})
    assert response.status_code == 200, response.text
    rid = response.json()["run_id"]
    wait_until(
        captain,
        lambda: any(c[0] == "GET" and c[1] == "/account" and SECRET in c[2] for c in auth_site.calls),
        seconds=35,
    )
    assert auth_site.calls[0][2] == "", "Fresh browser imported an existing session"
    response = captain.post(f"/api/scanners/auth/browser/{rid}/save")
    assert response.status_code == 200, response.text
    cookies, meta = load(origin)
    assert len(cookies) == 2 and meta["source_run_id"] == rid
    assert next(c for c in cookies if c["name"] == "session")["httpOnly"]
    second = response.json()["run_id"]
    wait_until(
        captain, lambda: any("sqlmap" in c[3].lower() and SECRET in c[2] for c in auth_site.calls), seconds=20
    )
    assert captain.post(f"/api/runs/{second}/stop").status_code == 200
    wait_until(captain, lambda: not runner.tasks and not bridge.capabilities)
