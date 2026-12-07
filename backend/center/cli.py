"""Offline maintenance. Restore refuses to run while a coordinator holds the data lock."""

import argparse
import fcntl
import getpass
import os
import shutil
import sqlite3
from pathlib import Path

from cryptography.fernet import Fernet


def restore(data, backup):
    data, backup = Path(data).resolve(), Path(backup).resolve()
    if not backup.is_file() or not (data / "vault.key").is_file():
        raise ValueError("Existing vault.key and a SQLite backup file are required")
    lock = (data / "center.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise ValueError("Stop the coordinator before restoring") from exc
    with lock:
        with sqlite3.connect(f"file:{backup}?mode=ro", uri=True) as source:
            if source.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Backup integrity check failed")
            vault = Fernet((data / "vault.key").read_bytes())
            # Verify the encryption key against available encrypted data.
            row = source.execute("SELECT value FROM flags LIMIT 1").fetchone()
            if row:
                vault.decrypt(row[0].encode())
            import json

            for (body,) in source.execute(
                "SELECT body FROM documents WHERE kind IN ('secrets','patch-backups')"
            ):
                vault.decrypt(json.loads(body)["ciphertext"].encode())
            if (data / "center.db").exists():
                shutil.copy2(data / "center.db", data / "before-restore.db")
            for suffix in ("-wal", "-shm"):
                (data / ("center.db" + suffix)).unlink(missing_ok=True)
            with sqlite3.connect(data / "center.db") as target:
                source.backup(target)
                target.execute("DELETE FROM sessions")
                # Restore never silently resumes scheduled or outbound automation.
                for did, body in target.execute(
                    "SELECT id,body FROM documents WHERE kind IN ('config','schedules')"
                ).fetchall():
                    value = json.loads(body)
                    if "mode" in value and "round_seconds" in value:
                        value["emergency"] = True
                        value["auto_submit"] = False
                    else:
                        value["enabled"] = False
                    target.execute("UPDATE documents SET body=? WHERE id=?", (json.dumps(value), did))
        (data / "center.db").chmod(0o600)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["restore", "reset-password"])
    parser.add_argument("--data", default=os.getenv("CENTER_DATA", "./data"))
    parser.add_argument("--backup")
    parser.add_argument("--user", default="captain")
    args = parser.parse_args()
    if args.command == "restore":
        if not args.backup:
            parser.error("--backup is required")
        restore(args.data, args.backup)
        print("Backup restored; sessions revoked, schedules disabled, Emergency Stop active.")
    else:
        os.environ["CENTER_DATA"] = str(Path(args.data).resolve())
        from sqlalchemy import delete, select

        from .db import DB, Session, User
        from .security import password_hash

        password = getpass.getpass("New password (12+ characters): ")
        if len(password) < 12:
            raise SystemExit("Password too short")
        with DB.begin() as db:
            user = db.scalar(select(User).where(User.name == args.user))
            if not user:
                raise SystemExit("Unknown user")
            user.password = password_hash(password)
            db.execute(delete(Session).where(Session.user_id == user.id))
        print("Password changed; existing user sessions revoked.")


if __name__ == "__main__":
    main()
