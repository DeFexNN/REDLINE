import csv
import hashlib
import json
import runpy
from pathlib import Path

import pytest

from center import library


@pytest.fixture
def catalog(tmp_path, monkeypatch):
    root, edb, nuclei = (tmp_path / name for name in ("library", "edb", "nuclei"))
    for p in (root, edb, nuclei):
        p.mkdir()
    (edb / "safe.py").write_text("# nginx 1.24.0 CVE-2024-10000\nprint('reference only')")
    with (edb / "files_exploits.csv").open("w") as f:
        writer = csv.DictWriter(f, fieldnames=["id", "file", "description", "codes", "type", "platform"])
        writer.writeheader()
        writer.writerow(
            {"id": "1", "file": "safe.py", "description": "nginx 1.24.0 test", "codes": "CVE-2024-10000"}
        )
        writer.writerow({"id": "2", "file": "../outside", "description": "Must not enter index"})
    (nuclei / "test.yaml").write_text(
        "id: test\ninfo:\n  name: nginx check\n  tags: nginx\n# CVE-2024-10000\n"
    )
    remote = root / "snapshots/links/2024"
    remote.mkdir(parents=True)
    for code in ("CVE-2024-10000", "CVE-2024-10001"):
        (remote / f"{code}.json").write_text(
            json.dumps(
                [
                    {"html_url": "https://github.com/example/reference", "description": "nginx reference"},
                    {"html_url": "javascript:alert(1)", "description": "unsafe URL"},
                ]
            )
        )
    (root / "github-pocs.json").write_text(
        json.dumps(
            {
                "directory": "snapshots/links",
                "revision": "a" * 40,
                "url": "https://github.com/nomi-sec/PoC-in-GitHub",
                "prepared": "test",
            }
        )
    )
    build = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/update-library.py"))["build"]
    build(root, edb, nuclei)
    monkeypatch.setenv("CENTER_LIBRARY", str(root))
    monkeypatch.setenv("CENTER_EXPLOITDB", str(edb))
    return root, edb


def test_all_sources_are_searchable_and_links_are_not_counted_as_files(catalog):
    stats = library.stats()
    assert stats["files"] == 2 and stats["links"] == 1
    assert library.search("nginx")["total"] == 3
    assert library.search("nginx", source="nuclei")["total"] == 1
    assert library.search("CVE-2024-10001")["total"] == 1
    assert library.search('" OR *; DROP TABLE items; --')["total"] == 0
    assert library.search("nginx", offset=1, limit=1)["items"]
    assert library.search("nginx", offset=10)["items"] == []
    assert library.search("ngin")["total"] == 0
    assert library.search("nginx 9.9")["total"] == 0


def test_file_contents_are_verified_and_never_executed(catalog):
    _, edb = catalog
    data = library.read("edb:1")
    assert "reference only" in data["text"]
    assert data["sha256"] == hashlib.sha256((edb / "safe.py").read_bytes()).hexdigest()
    assert data["review_required"]
    (edb / "safe.py").write_text("changed")
    with pytest.raises(ValueError, match="змінився"):
        library.read("edb:1")


def test_links_do_not_fetch_remote_code(catalog):
    entry = library.search("nginx", "github-pocs")["items"][0]
    assert entry["kind"] == "link" and entry["size"] == 0
    assert "ще не завантажено" in library.read(entry["id"])["text"]
    with pytest.raises(ValueError):
        library.read("../../etc/passwd")


def test_api_requires_login_and_returns_bounded_plain_text(captain, catalog):
    assert captain.get("/api/preparation/library/stats").json()["files"] == 2
    assert captain.get("/api/preparation/library", params={"q": "nginx"}).json()["total"] == 3
    answer = captain.get("/api/preparation/library/text", params={"entry_id": "edb:1"})
    assert answer.status_code == 200 and "reference only" in answer.json()["text"]
    captain.post("/api/logout")
    assert captain.get("/api/preparation/library/stats").status_code == 401


def test_missing_library_is_explicit(tmp_path, monkeypatch):
    monkeypatch.setenv("CENTER_LIBRARY", str(tmp_path / "absent"))
    assert library.stats()["available"] is False
    assert library.search("nginx")["items"] == []


def test_new_sources_keep_guides_separate_and_skip_duplicate_code(catalog):
    root, edb = catalog
    folder = root / "snapshots/vulhub/nginx"
    folder.mkdir(parents=True)
    guide = "# nginx example\nCVE-2024-10000\nReference material only."
    (folder / "README.md").write_text(guide)
    (folder / "duplicate.md").write_text(guide)
    (folder / "duplicate.py").write_bytes((edb / "safe.py").read_bytes())
    (folder / "example.py").write_text("# nginx example\nprint('new example')")
    (root / "vulhub.json").write_text(
        json.dumps(
            {
                "directory": "snapshots/vulhub",
                "revision": "b" * 40,
                "url": "https://github.com/vulhub/vulhub",
                "prepared": "test",
            }
        )
    )
    build = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/update-library.py"))["build"]
    build(root, edb, root.parent / "nuclei")
    stats = library.stats()
    assert stats["files"] == 3 and stats["guides"] == 1 and stats["links"] == 1
    result = library.search("nginx", source="vulhub")
    assert result["total"] == 2
    entry = next(r for r in result["items"] if r["kind"] == "guide")
    assert library.read(entry["id"])["text"] == guide
