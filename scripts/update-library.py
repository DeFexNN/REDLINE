#!/usr/bin/env python3
"""Prepare reference data only. Never import or execute downloaded code."""

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

SOURCES = {
    "metasploit": ("rapid7/metasploit-framework", "master"),
    "github-pocs": ("nomi-sec/PoC-in-GitHub", "master"),
    "vulhub": ("vulhub/vulhub", "master"),
    "payloads": ("swisskyrepo/PayloadsAllTheThings", "master"),
    "vulncheck": ("vulncheck-oss/initial-access-community", "main"),
}
REFERENCE_SOURCES = {"vulhub", "payloads", "vulncheck"}
REFERENCE_SUFFIXES = {".md", ".txt", ".py", ".rb", ".sh", ".pl", ".php", ".go"}
MAX_FILE = 2 * 1024 * 1024
USER_AGENT = "REDLINE-offline-library-preparation"
RESTRICTED = re.compile(
    r"(?:\bdenial.of.service\b|\bbrute.?force\b|\bfuzz(?:ing|er)?\b|/dos/|/ddos/|password.?spray|credential.?stuff)",
    re.I,
)


def request(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=15)


def fetch(root, source):
    if source == "metasploit" or source in REFERENCE_SOURCES:
        return fetch_sparse(root, source)
    repo, branch = SOURCES[source]
    with request(f"https://api.github.com/repos/{repo}/commits/{branch}") as response:
        revision = json.loads(response.read(1024 * 1024))["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Invalid upstream revision")
    dest = root / "snapshots" / f"{source}-{revision}"
    if dest.exists():
        print(json.dumps({"source": source, "cached": True, "revision": revision}), flush=True)
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=source + "-", dir=dest.parent))
        start = time.monotonic()
        count, packed, expanded = 0, 0, 0

        class BoundedStream:
            def read(self, size=-1):
                nonlocal packed
                if time.monotonic() - start > 100:
                    raise TimeoutError("Download deadline exceeded")
                data = response.read(min(size if size >= 0 else 65536, 1024 * 1024))
                packed += len(data)
                if packed > 256 * 1024 * 1024:
                    raise ValueError("Archive exceeds 256 MiB")
                return data

        try:
            with request(f"https://codeload.github.com/{repo}/tar.gz/{revision}") as response:
                with tarfile.open(fileobj=BoundedStream(), mode="r|gz") as archive:
                    for member in archive:
                        expanded += max(0, member.size)
                        if expanded > 1536 * 1024 * 1024:
                            raise ValueError("Archive expands beyond 1.5 GiB")
                        parts = PurePosixPath(member.name).parts[1:]
                        if not parts and member.isdir():
                            continue
                        if not parts or ".." in parts or any(p.startswith("/") for p in parts):
                            raise ValueError("Unsafe archive path")
                        relative = PurePosixPath(*parts)
                        name = relative.as_posix()
                        license_file = len(parts) == 1 and (
                            parts[0].upper().startswith("LICENSE") or parts[0] == "COPYING"
                        )
                        selected = (
                            license_file
                            or (
                                source == "metasploit"
                                and name.startswith("modules/")
                                and relative.suffix in (".rb", ".py")
                            )
                            or (
                                source == "github-pocs"
                                and len(parts) == 2
                                and re.fullmatch(r"\d{4}", parts[0])
                                and relative.suffix == ".json"
                            )
                        )
                        if not selected or not member.isfile() or member.size > MAX_FILE:
                            continue
                        stream = archive.extractfile(member)
                        if stream is None:
                            continue
                        data = stream.read(MAX_FILE + 1)
                        if len(data) > MAX_FILE:
                            raise ValueError("Oversized reference file")
                        path = stage.joinpath(*parts)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(data)
                        path.chmod(0o444)
                        count += 1
            if count < 100:
                raise ValueError("Source returned too few reference files")
            for directory in stage.rglob("*"):
                if directory.is_dir():
                    directory.chmod(0o755)
            stage.chmod(0o755)
            stage.rename(dest)
            print(
                json.dumps(
                    {"source": source, "files": count, "download_bytes": packed, "revision": revision}
                ),
                flush=True,
            )
        finally:
            if stage.exists():
                shutil.rmtree(stage)
    manifest = {
        "source": source,
        "url": f"https://github.com/{repo}",
        "revision": revision,
        "directory": str(dest.relative_to(root)),
        "prepared": datetime.now(timezone.utc).isoformat(),
    }
    path = root / f"{source}.json"
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(manifest, indent=2))
    temp.replace(path)


def fetch_sparse(root, source):
    """Fetch only module blobs; the full framework archive contains large assets."""
    repo, branch = SOURCES[source]
    parent = root / "snapshots"
    parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=source + "-", dir=parent))

    def git(*args, timeout=35):
        result = subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "filter.lfs.smudge=cat",
                "-c",
                "filter.lfs.required=false",
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode:
            raise ValueError("Source fetch failed: " + result.stderr[-500:])
        return result.stdout.strip()

    try:
        git(
            "clone",
            "--depth=1",
            "--filter=blob:none",
            "--sparse",
            "--no-checkout",
            "--branch",
            branch,
            f"https://github.com/{repo}.git",
            str(stage),
        )
        if source == "metasploit":
            git("-C", str(stage), "sparse-checkout", "set", "modules", timeout=10)
        else:
            git(
                "-C",
                str(stage),
                "sparse-checkout",
                "set",
                "--no-cone",
                *["**/*" + suffix for suffix in sorted(REFERENCE_SUFFIXES)],
                "/LICENSE*",
                "/COPYING*",
                timeout=10,
            )
        git("-C", str(stage), "checkout", "HEAD", timeout=65)
        revision = git("-C", str(stage), "rev-parse", "HEAD", timeout=5)
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("Invalid source revision")
        shutil.rmtree(stage / ".git")
        for path in stage.rglob("*"):
            if path.is_symlink():
                path.unlink()
            elif path.is_dir():
                path.chmod(0o755)
            else:
                path.chmod(0o444)
        stage.chmod(0o755)
        dest = parent / f"{source}-{revision}"
        if not dest.exists():
            stage.rename(dest)
        manifest = {
            "source": source,
            "url": f"https://github.com/{repo}",
            "revision": revision,
            "directory": str(dest.relative_to(root)),
            "prepared": datetime.now(timezone.utc).isoformat(),
        }
        path = root / f"{source}.json"
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(manifest, indent=2))
        temp.replace(path)
        print(
            json.dumps(
                {
                    "source": source,
                    "revision": revision,
                    "files": sum(1 for p in dest.rglob("*") if p.is_file()),
                }
            ),
            flush=True,
        )
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def build(root, edb, nuclei):
    target = root / "catalog.sqlite3"
    fd, temporary = tempfile.mkstemp(prefix="catalog-", suffix=".sqlite3", dir=root)
    os.close(fd)
    db = sqlite3.connect(temporary)
    db.execute(
        "CREATE TABLE sources(name TEXT PRIMARY KEY, url TEXT, revision TEXT, prepared TEXT, entries INTEGER)"
    )
    db.execute(
        "CREATE TABLE items(id TEXT PRIMARY KEY, source TEXT, title TEXT, kind TEXT, file TEXT, codes TEXT, url TEXT, sha256 TEXT, size INTEGER, restricted INTEGER, searchtext TEXT)"
    )
    db.execute("CREATE VIRTUAL TABLE entries USING fts5(searchtext, content=items, content_rowid=rowid)")
    db.execute("CREATE INDEX file_fingerprints ON items(sha256)")
    counts = {}

    def add(source, identity, title, kind, file, url, data=b"", codes="", extra=""):
        if len(data) > MAX_FILE:
            return
        text = data[:8192].decode("utf-8", errors="replace")
        codes += " " + " ".join(
            "CVE-" + v for v in re.findall(r"['\"]CVE['\"]\s*,\s*['\"](\d{4}-\d{4,})", text, re.I)
        )
        codes = " ".join(sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", codes + " " + text, re.I))))
        haystack = " ".join((title, file, codes, extra, text))
        risk = int(bool(RESTRICTED.search(haystack)))
        result = db.execute(
            "INSERT OR IGNORE INTO items VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                identity,
                source,
                title[:500],
                kind,
                file,
                codes,
                url,
                hashlib.sha256(data).hexdigest() if kind != "link" else "",
                len(data),
                risk,
                haystack,
            ),
        )
        if result.rowcount:
            counts[source] = counts.get(source, 0) + 1
        elif kind == "link":
            db.execute(
                "UPDATE items SET codes=codes||' '||?, searchtext=searchtext||' '||? WHERE id=?",
                (codes, haystack, identity),
            )

    csv_path = edb / "files_exploits.csv"
    if csv_path.is_file():
        with csv_path.open(newline="", errors="replace") as f:
            for row in csv.DictReader(f):
                relative = Path(row["file"])
                path = (edb / relative).resolve()
                if (
                    relative.is_absolute()
                    or not path.is_relative_to(edb.resolve())
                    or not path.is_file()
                    or path.stat().st_size > MAX_FILE
                ):
                    continue
                add(
                    "exploitdb",
                    "edb:" + row["id"],
                    row["description"],
                    "script",
                    row["file"],
                    "https://www.exploit-db.com/exploits/" + row["id"],
                    path.read_bytes(),
                    row.get("codes", ""),
                    row.get("platform", "") + " " + row.get("type", ""),
                )
        db.execute(
            "INSERT INTO sources VALUES(?,?,?,?,?)",
            (
                "exploitdb",
                "https://gitlab.com/exploit-database/exploitdb",
                "local installed snapshot",
                datetime.fromtimestamp(csv_path.stat().st_mtime, timezone.utc).isoformat(),
                counts.get("exploitdb", 0),
            ),
        )
    if nuclei.is_dir():
        destination = (
            root
            / "snapshots"
            / (
                "nuclei-"
                + hashlib.sha256(
                    (nuclei / ".checksum").read_bytes()
                    if (nuclei / ".checksum").exists()
                    else str(nuclei.stat().st_mtime_ns).encode()
                ).hexdigest()[:16]
            )
        )
        for path in sorted(nuclei.rglob("*.yaml")):
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE:
                continue
            relative = path.relative_to(nuclei)
            data = path.read_bytes()
            out = destination / relative
            out.parent.mkdir(parents=True, exist_ok=True)
            if not out.exists():
                out.write_bytes(data)
                out.chmod(0o444)
            text = data[:4096].decode(errors="replace")
            match = re.search(r"(?m)^\s+name:\s*(.+)$", text)
            add(
                "nuclei",
                "nuclei:" + relative.as_posix(),
                match[1].strip(" \"'") if match else path.stem,
                "template",
                str(out.relative_to(root)),
                "https://github.com/projectdiscovery/nuclei-templates/blob/main/" + relative.as_posix(),
                data,
            )
        if (nuclei / "LICENSE.md").is_file():
            shutil.copyfile(nuclei / "LICENSE.md", destination / "LICENSE.md")
        db.execute(
            "INSERT INTO sources VALUES(?,?,?,?,?)",
            (
                "nuclei",
                "https://github.com/projectdiscovery/nuclei-templates",
                destination.name,
                datetime.now(timezone.utc).isoformat(),
                counts.get("nuclei", 0),
            ),
        )
    for source, (repo, _) in SOURCES.items():
        manifest_path = root / f"{source}.json"
        if not manifest_path.exists():
            continue
        manifest = json.loads(manifest_path.read_text())
        directory = (root / manifest["directory"]).resolve()
        if not directory.is_relative_to(root.resolve()):
            raise ValueError("Source directory escapes library")
        if source == "metasploit":
            for path in sorted((directory / "modules").rglob("*")):
                if not path.is_file() or path.is_symlink() or path.suffix not in (".rb", ".py"):
                    continue
                relative = path.relative_to(directory).as_posix()
                data = path.read_bytes()
                text = data[:8192].decode(errors="replace")
                name = re.search(r"['\"]Name['\"]\s*=>\s*['\"]([^'\"\n]+)", text)
                add(
                    source,
                    "msf:" + relative,
                    name[1] if name else path.stem.replace("_", " "),
                    "module",
                    str(path.relative_to(root)),
                    f"https://github.com/{repo}/blob/{manifest['revision']}/{relative}",
                    data,
                )
        elif source in REFERENCE_SOURCES:
            seen = set()
            for path in sorted(directory.rglob("*")):
                if (
                    not path.is_file()
                    or path.is_symlink()
                    or path.suffix.lower() not in REFERENCE_SUFFIXES
                    or path.stat().st_size > MAX_FILE
                ):
                    continue
                relative = path.relative_to(directory)
                if len(relative.parts) < 2 or any(part.startswith(".") for part in relative.parts):
                    continue
                data = path.read_bytes()
                fingerprint = hashlib.sha256(data).hexdigest()
                if (
                    fingerprint in seen
                    or db.execute("SELECT 1 FROM items WHERE sha256=? LIMIT 1", (fingerprint,)).fetchone()
                ):
                    continue
                seen.add(fingerprint)
                text = data[:8192].decode(errors="replace")
                heading = re.search(r"(?m)^#\s+(.+)$", text)
                title = relative.parent.as_posix() + " · " + (heading[1] if heading else path.stem)
                kind = "guide" if path.suffix.lower() in (".md", ".txt") else "script"
                add(
                    source,
                    source + ":" + relative.as_posix(),
                    title,
                    kind,
                    str(path.relative_to(root)),
                    f"https://github.com/{repo}/blob/{manifest['revision']}/{relative.as_posix()}",
                    data,
                )
        else:
            for path in sorted(directory.glob("*/*.json")):
                values = json.loads(path.read_text())
                if not isinstance(values, list):
                    continue
                for value in values:
                    url = value.get("html_url", "")
                    if not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/?", url):
                        continue
                    title = value.get("description") or value.get("full_name") or path.stem
                    add(
                        source,
                        "gh:" + hashlib.sha256(url.lower().rstrip("/").encode()).hexdigest()[:24],
                        path.stem + " · " + title,
                        "link",
                        "",
                        url,
                        codes=path.stem,
                    )
        db.execute(
            "INSERT INTO sources VALUES(?,?,?,?,?)",
            (source, manifest["url"], manifest["revision"], manifest["prepared"], counts.get(source, 0)),
        )
    db.execute("INSERT INTO entries(entries) VALUES('rebuild')")
    db.execute("CREATE INDEX source_index ON items(source)")
    db.commit()
    assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    db.close()
    os.chmod(temporary, 0o444)
    os.replace(temporary, target)
    print(json.dumps({"catalog": str(target), "counts": counts, "bytes": target.stat().st_size}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("fetch", "build"))
    parser.add_argument("--root", type=Path, default=Path.home() / ".local/share/redline-library")
    parser.add_argument("--source", choices=tuple(SOURCES))
    parser.add_argument("--exploitdb", type=Path, default=Path("/usr/share/exploitdb"))
    parser.add_argument("--nuclei", type=Path, default=Path.home() / "nuclei-templates")
    args = parser.parse_args()
    args.root = args.root.resolve()
    args.exploitdb = args.exploitdb.resolve()
    args.nuclei = args.nuclei.resolve()
    args.root.mkdir(parents=True, exist_ok=True)
    if args.action == "fetch":
        if not args.source:
            parser.error("fetch requires --source")
        fetch(args.root, args.source)
    else:
        build(args.root, args.exploitdb, args.nuclei)


if __name__ == "__main__":
    main()
