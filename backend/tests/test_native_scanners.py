import subprocess

import pytest
from test_fleet import setup_game, wait_until

from center.bridge import bridge
from center.runner import runner
from center.scanner_worker.main import command


def available():
    return (
        subprocess.run(
            ["docker", "image", "inspect", "adcc-worker-scanners:local"], capture_output=True, timeout=10
        ).returncode
        == 0
    )


def test_scanner_commands_use_native_tools_without_dumping():
    sql = command("sqlmap", "http://127.0.0.2:8000/", "http://127.0.0.1:1234")
    assert "/opt/sqlmap/sqlmap.py" in sql and "--technique=BE" in sql
    assert not any(arg.startswith(("--dump", "--os-", "--sql-shell")) for arg in sql)
    nuclei = command("nuclei", "http://127.0.0.2:8000/", "http://127.0.0.1:1234")
    assert nuclei[0] == "nuclei" and "-ni" in nuclei and "-proxy" in nuclei


def test_scanner_rejects_unknown_service(captain):
    response = captain.post("/api/scanners/run", json={"engine": "sqlmap", "host": "192.0.2.1", "port": 80})
    assert response.status_code == 422
    assert (
        captain.post(
            "/api/scanners/run", json={"engine": "shell", "host": "127.0.0.2", "port": 80}
        ).status_code
        == 422
    )


@pytest.mark.skipif(not available(), reason="Native worker missing")
def test_actual_sqlmap_uses_bridge_and_keeps_output(captain, game_server):
    setup_game(captain, game_server)
    response = captain.post(
        "/api/scanners/run", json={"engine": "sqlmap", "host": "127.0.0.2", "port": game_server.server_port}
    )
    assert response.status_code == 200, response.text
    rid = response.json()["run_id"]
    result = wait_until(
        captain,
        lambda: (
            r
            if (r := captain.get(f"/api/runs/{rid}").json())["status"] not in ("Queued", "Running")
            else None
        ),
        seconds=35,
    )
    assert result["status"] == "Succeeded", result
    assert game_server.calls
    original = captain.get(f"/api/grep-helper/runs/{rid}/stdout").json()
    assert "sqlmap" in original["output"] and '"requests":' in original["output"]
    wait_until(captain, lambda: not bridge.capabilities and rid not in runner.tasks)


@pytest.mark.skipif(not available(), reason="Native worker missing")
def test_actual_nuclei_cancellation_cleans_worker(captain, game_server):
    setup_game(captain, game_server)
    response = captain.post(
        "/api/scanners/run", json={"engine": "nuclei", "host": "127.0.0.2", "port": game_server.server_port}
    )
    assert response.status_code == 200, response.text
    rid = response.json()["run_id"]
    wait_until(captain, lambda: captain.get(f"/api/runs/{rid}").json()["status"] == "Running")
    wait_until(captain, lambda: game_server.calls, seconds=40)
    assert captain.post(f"/api/runs/{rid}/stop").status_code == 200
    wait_until(captain, lambda: not bridge.capabilities and rid not in runner.tasks)
    assert captain.get(f"/api/runs/{rid}").json()["status"] == "Cancelled"


@pytest.mark.skipif(not available(), reason="Native worker missing")
def test_primary_scan_automatically_starts_native_and_cancel_stops_children(captain, game_server):
    setup_game(captain, game_server)
    response = captain.post(
        "/api/preparation/network/scan",
        json={
            "scope": "127.0.0.2",
            "ports": str(game_server.server_port),
            "check_services": True,
            "native_tools": True,
        },
    )
    assert response.status_code == 200, response.text
    jid = response.json()["job_id"]
    jobs = wait_until(captain, lambda: captain.get("/api/scanners/jobs").json(), seconds=15)
    assert jobs[0]["engine"] in ("httpx", "katana")
    assert captain.post(f"/api/preparation/network/scans/{jid}/cancel").status_code == 200
    wait_until(captain, lambda: not bridge.capabilities and not runner.tasks, seconds=15)
    result = next(j for j in captain.get("/api/preparation/network/scans").json() if j["id"] == jid)
    assert result["body"]["status"] == "Cancelled"
    assert all(j["status"] not in ("Running", "Queued") for j in captain.get("/api/scanners/jobs").json())


def test_native_proxy_never_forwards_another_service(monkeypatch):
    import sys
    import threading
    from http.server import ThreadingHTTPServer
    from types import SimpleNamespace

    import httpx

    from center.scanner_worker import main as worker

    sent = []

    def forward(method, url, **kwargs):
        sent.append((method, url, kwargs))
        return {"status": 200, "headers": {"content-type": "text/plain"}, "body": b"actual response"}

    monkeypatch.setitem(sys.modules, "adcc", SimpleNamespace(http=forward))
    monkeypatch.setattr(worker, "CONFIG", {"url": "http://192.0.2.10:8000/"}, raising=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), worker.Proxy)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(proxy=f"http://127.0.0.1:{server.server_port}", timeout=3) as client:
            good = client.get("http://192.0.2.10:8000/query?q=hello")
            assert good.status_code == 200 and good.text == "actual response"
            assert client.get("http://192.0.2.11:8000/").status_code == 502
            assert client.get("http://192.0.2.10:9000/").status_code == 502
            assert client.delete("http://192.0.2.10:8000/").status_code == 501
        assert len(sent) == 1
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


@pytest.fixture
def native_site():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlsplit

    class Site(BaseHTTPRequestHandler):
        calls = []

        def log_message(self, *args):
            pass

        def do_GET(self):
            self.calls.append(self.path)
            path = urlsplit(self.path).path
            responses = {
                "/": (
                    "text/html",
                    '<html><a href="/search?q=one">Search</a><script src="/app.js"></script><form action="/find"><input name="q"></form></html>',
                ),
                "/app.js": ("application/javascript", 'fetch("/api/hidden?id=2");'),
                "/api/hidden": ("application/json", '{"ok":true}'),
                "/search": ("text/html", "Search result"),
                "/find": ("text/html", "Find result"),
            }
            content_type, content = responses.get(path, ("text/plain", "missing"))
            body = content.encode()
            self.send_response(200 if path in responses else 404)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.2", 0), Site)
    server.calls = Site.calls
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=3)
    server.server_close()


@pytest.mark.skipif(not available(), reason="Native worker missing")
def test_actual_katana_finds_javascript_api_and_hands_urls_to_sqlmap(captain, native_site):
    import json

    from center.db import DB, Document, Run

    setup_game(captain, native_site)
    response = captain.post(
        "/api/scanners/run", json={"engine": "katana", "host": "127.0.0.2", "port": native_site.server_port}
    )
    assert response.status_code == 200, response.text
    rid = response.json()["run_id"]
    result = wait_until(
        captain,
        lambda: (
            r
            if (r := captain.get(f"/api/runs/{rid}").json())["status"] not in ("Queued", "Running")
            else None
        ),
        seconds=40,
    )
    assert result["status"] == "Succeeded", result
    wait_until(captain, lambda: rid not in runner.tasks)
    assert any("/api/hidden" in path for path in native_site.calls)
    response = captain.post(
        "/api/scanners/run", json={"engine": "sqlmap", "host": "127.0.0.2", "port": native_site.server_port}
    )
    assert response.status_code == 200, response.text
    second_id = response.json()["run_id"]
    with DB() as db:
        run = db.get(Run, second_id)
        script = db.get(Document, run.document_id)
        seeds = json.loads(script.body["files"]["seed-urls.json"])
    assert any("/api/hidden" in url for url in seeds), seeds
    wait_until(
        captain, lambda: "-m /tmp/targets.txt" in captain.get(f"/api/runs/{second_id}").json()["output"]
    )
    assert captain.post(f"/api/runs/{second_id}/stop").status_code == 200
    wait_until(captain, lambda: not bridge.capabilities and second_id not in runner.tasks)


def test_native_https_proxy_is_scoped_and_forwards_to_sdk(monkeypatch, tmp_path):
    import sys
    import threading
    from http.server import ThreadingHTTPServer
    from types import SimpleNamespace

    import httpx

    from center.scanner_worker import main as worker

    sent = []

    def forward(method, url, **kwargs):
        sent.append(url)
        return {"status": 200, "headers": {}, "body": b"TLS forwarded through SDK"}

    monkeypatch.setitem(sys.modules, "adcc", SimpleNamespace(http=forward))
    monkeypatch.setattr(worker, "CONFIG", {"url": "https://192.0.2.10:8443/"}, raising=False)
    monkeypatch.setattr(worker, "TLS_CONTEXT", worker.local_tls_context(tmp_path), raising=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), worker.Proxy)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(proxy=f"http://127.0.0.1:{server.server_port}", verify=False, timeout=3) as client:
            response = client.get("https://192.0.2.10:8443/api/test?q=1")
            assert response.text == "TLS forwarded through SDK"
            with pytest.raises(httpx.ProxyError):
                client.get("https://192.0.2.10:9000/")
        assert sent == ["https://192.0.2.10:8443/api/test?q=1"]
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


@pytest.mark.skipif(not available(), reason="Native worker missing")
def test_entire_native_chain_runs_and_hands_off_urls(captain, native_site, monkeypatch):
    # Real binaries, shortened run deadlines so this integration test stays bounded.
    original = runner.launch

    def bounded(script, options):
        return original(
            script, {**options, "timeout": 8 if script.body.get("engine") in ("nuclei", "sqlmap") else 20}
        )

    monkeypatch.setattr(runner, "launch", bounded)
    setup_game(captain, native_site)
    response = captain.post(
        "/api/preparation/network/scan",
        json={
            "scope": "127.0.0.2",
            "ports": str(native_site.server_port),
            "check_services": True,
            "native_tools": True,
        },
    )
    assert response.status_code == 200, response.text
    jid = response.json()["job_id"]
    report = wait_until(
        captain,
        lambda: next(
            (
                j["body"]
                for j in captain.get("/api/preparation/network/scans").json()
                if j["id"] == jid and j["body"]["status"] != "Running"
            ),
            None,
        ),
        seconds=50,
    )
    assessment = report["results"][0]["assessment"]
    assert [r["engine"] for r in assessment["native_runs"]] == ["httpx", "katana", "sqlmap", "nuclei"]
    assert any("/api/hidden" in url for url in assessment["discovered_urls"])
    assert report["results"][0]["native_fingerprint"]["status"] == 200
    assert all(r["status"] not in ("Running", "Queued") for r in assessment["native_runs"])
    assert any(r["status"] == "Partial" for r in assessment["native_runs"])
    assert not bridge.capabilities and not runner.tasks


def test_sqlmap_auth_refusal_is_reported_as_partial(captain):
    from center.db import DB, Document, Run
    from center.native_scanners import finalize_run
    from center.security import encrypt

    with DB.begin() as db:
        doc = Document(kind="scanner-jobs", name="protected page", body={"engine": "sqlmap"})
        db.add(doc)
        db.flush()
        run = Run(document_id=doc.id, status="Succeeded", exit_code=0)
        db.add(run)
        db.flush()
        rid = run.id
        db.add(
            Document(
                kind="run-stdout",
                name=str(rid),
                body={
                    "ciphertext": encrypt(
                        '[ERROR] not authorized, skipping URL\n{"engine":"sqlmap","requests":3,"proxy_errors":0,"exit_code":0}\n'
                    )
                },
            )
        )
    finalize_run(rid)
    result = captain.get("/api/scanners/jobs").json()[0]
    assert result["status"] == "Partial" and result["requests"] == 3
    assert "401/403" in result["detail"]
