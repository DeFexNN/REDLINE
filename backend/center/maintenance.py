import json
import os
import sqlite3
import subprocess
import time

from .db import DATA


def backup_database():
    folder = DATA / "backups"
    folder.mkdir(exist_ok=True, mode=0o700)
    name = f"center-{time.time_ns()}.db"
    target = folder / name
    with sqlite3.connect(DATA / "center.db") as source, sqlite3.connect(target) as dest:
        deadline = time.monotonic() + 10

        def progress(status, remaining, total):
            if time.monotonic() > deadline:
                raise TimeoutError("SQLite backup exceeded its 10-second budget")

        source.backup(dest, pages=64, progress=progress, sleep=0.01)
    target.chmod(0o600)
    return name


def git_snapshot(document, author):
    """Generated file paths only; no user paths, commands, hooks or shell interpolation."""
    root = DATA / "git"
    root.mkdir(exist_ok=True, mode=0o700)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(DATA),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }

    def git(*args):
        return subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-C", str(root), *args],
            env=env,
            capture_output=True,
            timeout=5,
            check=True,
        )

    if not (root / ".git").exists():
        git("init")
    filename = f"{document.kind}-{document.id}.json"
    (root / filename).write_text(
        json.dumps({"name": document.name, "body": document.body}, ensure_ascii=False, indent=2)
    )
    git("add", "--", filename)
    git(
        "-c",
        "user.name=Command Center",
        "-c",
        "user.email=local@command.center",
        "commit",
        "--allow-empty",
        "-m",
        f"{document.kind} #{document.id} rev {document.revision} by {author}",
    )
    return git("rev-parse", "HEAD").stdout.decode().strip()
