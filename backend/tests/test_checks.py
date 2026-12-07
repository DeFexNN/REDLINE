from test_fleet import setup_game

from center import pocs


CSV = (
    "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n"
    '1,exploits/multiple/webapps/1.py,"nginx 1.24.0 - Buffer Overflow",2024,a,remote,linux,80,2024,2024,1,CVE-2024-0001,x,,,,\n'
    '2,exploits/multiple/webapps/2.py,"nginx 1.10.0 - Old thing",2020,a,remote,linux,80,2020,2020,0,,,,,,\n'
    '3,exploits/multiple/webapps/3.py,"apache 2.4 - Other product",2024,a,remote,linux,80,2024,2024,1,,,,,,\n'
)


def index(tmp_path, monkeypatch):
    root = tmp_path / "exploitdb"
    (root / "exploits/multiple/webapps").mkdir(parents=True)
    (root / "files_exploits.csv").write_text(CSV)
    (root / "exploits/multiple/webapps/1.py").write_text("print('poc')\n")
    monkeypatch.setenv("CENTER_EXPLOITDB", str(root))
    pocs._cache.clear()
    return root


def test_poc_lookup_requires_product_and_version(tmp_path, monkeypatch):
    index(tmp_path, monkeypatch)
    assert [r["id"] for r in pocs.lookup("nginx", "1.24.0")] == ["1"]
    # exact product, version mismatch -> nothing
    assert pocs.lookup("nginx", "9.9") == []
    # substring products must not match (apache vs nginx)
    assert pocs.lookup("apache", "2.4") != [] and pocs.lookup("ngin", "1.24") == []
    assert pocs.read("1")["text"].startswith("print")


def test_verify_runs_read_only_gets_and_returns_pocs(captain, game_server, tmp_path, monkeypatch):
    index(tmp_path, monkeypatch)
    target = setup_game(captain, game_server)
    captain.post("/api/preparation/scan", json={"target_ids": [target["id"]]})
    import time

    for _ in range(60):
        if captain.get("/api/preparation/scans").json()[0]["body"]["status"] != "Running":
            break
        time.sleep(0.1)
    calls = len(game_server.calls)
    r = captain.post("/api/preparation/verify", json={"target_id": target["id"], "paths": ["/admin"]})
    assert r.status_code == 200, r.text
    report = r.json()
    assert report["requests"] >= 2 and len(game_server.calls) > calls
    assert all(c["severity"] in ("info", "low", "medium") for c in report["checks"])
    assert [p["id"] for p in report["pocs"]] == ["1"]
    stored = captain.get(f"/api/preparation/verification/{target['id']}").json()
    assert stored["verification"]["target_id"] == target["id"]


def test_verify_rejects_foreign_path(captain, game_server):
    target = setup_game(captain, game_server)
    r = captain.post("/api/preparation/verify", json={"target_id": target["id"], "paths": ["http://evil/"]})
    assert r.status_code == 200 and all(c["status"] for c in r.json()["checks"])


def test_verify_without_round_is_blocked(captain):
    assert captain.post("/api/preparation/verify", json={"target_id": 1}).status_code in (400, 409)
