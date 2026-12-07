import json

import pytest
from test_discovery import scan
from test_oneclick import prepare

from center import webmap
from center.config import save_settings, settings


def test_reference_parser_preserves_get_and_post_without_running_code():
    links, forms = webmap.references(
        """<html><a href="/notes">notes</a><script src="/app.js"></script><form method="POST" action="/save"><input name="text"></form></html>
fetch('/read'); fetch('/write', {method:'POST'}); axios.get('/other'); xhr.open('POST','/xhr-write'); fetch('/dynamic',{method: verb});
//# sourceMappingURL=app.js.map
""",
        "/",
        "text/html",
    )
    assert ("/read", "request in code", "GET") in links
    assert ("/write", "request in code", "POST") in links
    assert ("app.js.map", "source map", "GET") in links
    assert ("/xhr-write", "request in code", "POST") in links
    assert ("/dynamic", "request in code", "UNKNOWN") in links
    assert forms[0]["fields"] == ["text"] and forms[0]["method"] == "POST"


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org/a",
        "http://127.0.0.2:9000/api",
        "/logout",
        "/api/delete.php",
        "/x?action[]=delete",
        "/x?token=secret",
        "http://[bad",
        "/photo.png",
    ],
)
def test_external_or_mutating_references_are_not_requested(url):
    assert webmap.safe_reference("http://127.0.0.2:8080", "/", url)[0] is None


def install_site(monkeypatch, server, many=False):
    payload = "FLAG{SOURCE_CODE_123456789}"

    def reply(self):
        self.calls.append(self.path)
        pages = {
            "/": (
                '<html><a href="/notes">notes</a><script src="/app.js"></script><a href="/logout">logout</a><a href="http://example.org/out">outside</a><form method="POST" action="/save"><input name="text"></form></html>',
                "text/html",
            ),
            "/app.js": (
                "fetch('/api/info'); fetch('/api/write', {method:'POST'}); /* "
                + payload
                + " */\n//# sourceMappingURL=app.js.map",
                "application/javascript",
            ),
            "/app.js.map": (
                json.dumps({"sources": ["src.js"], "sourcesContent": ["fetch('/from-source-map');"]}),
                "application/json",
            ),
            "/robots.txt": ("Disallow: /private-note", "text/plain"),
            "/sitemap.xml": ("<urlset><url><loc>/from-sitemap</loc></url></urlset>", "application/xml"),
        }
        if many:
            pages["/"] = (
                "<html>" + "".join(f'<a href="/page-{i}">page</a>' for i in range(35)) + "</html>",
                "text/html",
            )
        body, typ = pages.get(self.path, ("hello", "text/plain"))
        raw = body.encode()
        self.send_response(
            200
            if self.path in pages
            or self.path.startswith(("/page-", "/notes", "/api/info", "/private-note", "/from-"))
            else 404
        )
        self.send_header("Content-Type", typ)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    monkeypatch.setattr(server.RequestHandlerClass, "do_GET", reply)
    return payload


def test_crawl_maps_files_api_forms_and_protects_candidate_flags(captain, game_server, monkeypatch):
    prepare(monkeypatch, game_server)
    cfg = settings()
    cfg.flag_pattern = ""
    save_settings(cfg)
    payload = install_site(monkeypatch, game_server)
    report = scan(captain, "127.0.0.2", check_services=True)["results"][0]["assessment"]
    mapping = report["web_map"]
    paths = {p["path"] for p in mapping["pages"]}
    assert {
        "/",
        "/notes",
        "/app.js",
        "/app.js.map",
        "/api/info",
        "/from-source-map",
        "/private-note",
        "/from-sitemap",
    } <= paths
    assert "/logout" not in game_server.calls and "/api/write" not in game_server.calls
    assert mapping["forms"][0]["method"] == "POST" and mapping["flag_candidates"] > 0
    assert payload not in json.dumps(mapping)
    page = next(p for p in mapping["pages"] if p["path"] == "/app.js")
    public = captain.get(f"/api/runs/{page['run_id']}").json()
    assert payload not in public["output"]
    private = captain.get(f"/api/grep-helper/runs/{page['run_id']}/stdout").json()
    assert payload in private["output"]
    assert captain.get("/api/flags").json() == []  # no guessed format or auto submission
    assert captain.post(f"/api/preparation/methods/{page['run_id']}/script").status_code == 200


def test_partial_map_continues_on_next_scan(captain, game_server, monkeypatch):
    prepare(monkeypatch, game_server)
    install_site(monkeypatch, game_server, many=True)
    first = scan(captain, "127.0.0.2", check_services=True)["results"][0]["assessment"]["web_map"]
    assert first["status"] == "Partial" and first["remaining"] > 0
    old = {p["path"] for p in first["pages"]}
    second = scan(captain, "127.0.0.2", check_services=True)["results"][0]["assessment"]["web_map"]
    assert {p["path"] for p in second["pages"]} > old
