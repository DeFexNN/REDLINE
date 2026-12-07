import ast

import pytest
from test_fleet import setup_game, wait_until
from test_runner import create_script

from center.bridge import bridge
from center.preparation import parse_nmap


def xml(host, port):
    return f'<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><address addr="{host}" addrtype="ipv4"/><ports><port protocol="tcp" portid="{port}"><state state="open"/><service name="http" product="nginx" version="1.24.0"/></port></ports></host></nmaprun>'.encode()


def test_nmap_import_is_offline_and_scope_checked(captain, game_server):
    target = setup_game(captain, game_server)
    result = captain.post(
        "/api/preparation/import?format=nmap",
        files={"file": ("scan.xml", xml("127.0.0.2", game_server.server_port))},
    )
    assert result.status_code == 200, result.text
    assert result.json() == {"imported": 1, "network_requests": 0} and not game_server.calls
    obs = captain.get(f"/api/preparation/recommendations/{target['id']}").json()["observation"]
    assert obs["product"] == "nginx" and obs["version"] == "1.24.0"
    for host, port in [("192.0.2.1", game_server.server_port), ("127.0.0.2", 1)]:
        assert (
            captain.post(
                "/api/preparation/import?format=nmap", files={"file": ("scan.xml", xml(host, port))}
            ).status_code
            == 400
        )


def test_xml_entities_not_expanded():
    with pytest.raises(ValueError):
        parse_nmap(b'<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>')


def test_sqlmap_import_autofills_without_execution(captain, game_server):
    target = setup_game(captain, game_server)
    data = f"URL: http://127.0.0.2:{game_server.server_port}/item?id=7\nParameter: id (GET)\n    Type: boolean-based blind\n    Title: AND boolean-based\n    Payload: id=7; touch /forbidden\nback-end DBMS: SQLite\n".encode()
    url = f"/api/preparation/import?format=sqlmap&target_id={target['id']}"
    r = captain.post(url, files={"file": ("log", data)})
    assert r.status_code == 200, r.text
    obs = captain.get(f"/api/preparation/recommendations/{target['id']}").json()["observation"]
    assert obs["path"] == "/item?id=7" and obs["parameter"] == "id (GET)" and obs["dbms"] == "SQLite"
    assert "touch" not in str(obs) and not game_server.calls
    assert (
        captain.post(url, files={"file": ("log", data.replace(b"127.0.0.2", b"192.0.2.1"))}).status_code
        == 400
    )


def test_template_data_cannot_inject_python(captain, game_server):
    target = setup_game(captain, game_server)
    path = "/item?id=';__import__('os').system('bad')"
    r = captain.post(
        "/api/preparation/instantiate",
        json={"target_id": target["id"], "template_id": "http-response", "path": path},
    )
    assert r.status_code == 200, r.text
    ast.parse(r.json()["body"]["files"]["main.py"])
    assert "adcc.py" in r.json()["body"]["files"] and not game_server.calls


def test_discovery_and_exact_version_binding(captain, game_server):
    target = setup_game(captain, game_server)
    r = captain.post("/api/preparation/scan", json={"target_ids": [target["id"]]})
    assert r.status_code == 200, r.text
    wait_until(
        captain, lambda: captain.get("/api/preparation/scans").json()[0]["body"]["status"] != "Running"
    )
    assert game_server.calls == ["/"]
    advice = captain.get(f"/api/preparation/recommendations/{target['id']}").json()
    assert advice["observation"]["product"] == "nginx" and advice["observation"]["version"] == "1.24.0"
    assert captain.post("/api/preparation/scan", json={"target_ids": [target["id"]]}).status_code == 429
    sid = create_script(captain, "print('reviewed')")
    assert (
        captain.post(
            "/api/preparation/bindings",
            json={"script_id": sid, "product": "nginx", "version": "1.24.0", "protocol": "http"},
        ).status_code
        == 200
    )
    assert len(captain.get(f"/api/preparation/recommendations/{target['id']}").json()["matched_scripts"]) == 1
    assert captain.get("/api/automation/campaigns").json() == []


def test_local_knowledge_search(captain):
    r = captain.get("/api/preparation/knowledge?q=sqlmap").json()
    assert r["ai"] is False and r["articles"][0]["id"] == "sqlmap"


def test_capability_target_pinned_before_first_request(captain, game_server):
    target = setup_game(captain, game_server)
    cap = bridge.issue(999, target["body"])
    assert cap.target["host"] == "127.0.0.2"
    bridge.revoke(cap.token)
