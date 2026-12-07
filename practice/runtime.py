"""Actual isolated HTTP, TCP and SSH/SFTP services for the local training arena."""

import asyncio
import hmac
import json
import os
import shutil
import sqlite3
import threading
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

import asyncssh

ROOT = Path(os.environ.get("LAB_WORKSPACE", "/workspace"))
SOURCE = ROOT / "srv/app/service.py"
SANDBOX = ROOT / "srv/sandbox"
DATABASE = ROOT / "notes.db"
CHECKER_KEY = Path("/config/checker.txt")
os.environ["LAB_DATABASE"] = str(DATABASE)


def initialize():
    SOURCE.parent.mkdir(parents=True, exist_ok=True)
    SANDBOX.mkdir(parents=True, exist_ok=True)
    if not SOURCE.exists():
        shutil.copyfile(Path(__file__).with_name("service.py"), SOURCE)
    with sqlite3.connect(DATABASE) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT)"
        )
        db.execute("INSERT OR IGNORE INTO notes VALUES(1, 'public', 'hello', 'Welcome to Pocket Notes')")


def load_app():
    namespace = {"__name__": "pocket_notes", "__file__": str(SOURCE)}
    exec(compile(SOURCE.read_text(), str(SOURCE), "exec"), namespace)  # noqa: S102 -- intentionally executes the isolated team's own source
    return namespace["app"]


def json_response(start_response, status, body):
    encoded = json.dumps(body).encode()
    start_response(
        status,
        [("Content-Type", "application/json"), ("Content-Length", str(len(encoded)))],
    )
    return [encoded]


def application(environ, start_response):
    path = environ.get("PATH_INFO", "")
    if path == "/checker/flag":
        token = environ.get("HTTP_X_CHECKER_KEY", "")
        if not hmac.compare_digest(token, CHECKER_KEY.read_text().strip()):
            return json_response(start_response, "403 Forbidden", {"error": "Checker only"})
        if environ.get("REQUEST_METHOD") == "POST":
            size = int(environ.get("CONTENT_LENGTH") or 0)
            if not 0 < size <= 4096:
                return json_response(start_response, "400 Bad Request", {"error": "Invalid length"})
            data = json.load(__import__("io").BytesIO(environ["wsgi.input"].read(size)))
            flag = data["flag"]
            if not isinstance(flag, str) or len(flag) > 100:
                return json_response(start_response, "400 Bad Request", {"error": "Invalid flag"})
            with sqlite3.connect(DATABASE) as db:
                db.execute(
                    "INSERT OR REPLACE INTO notes VALUES(141, 'checker', 'private', ?)",
                    (flag,),
                )
            temporary = SANDBOX / "flag.next"
            temporary.write_text(flag + "\n")
            temporary.replace(SANDBOX / "flag.txt")
            return json_response(start_response, "200 OK", {"stored": True})
        with sqlite3.connect(DATABASE) as db:
            row = db.execute("SELECT body FROM notes WHERE id = 141").fetchone()
        return json_response(start_response, "200 OK", {"flag": row[0] if row else ""})
    try:
        return load_app()(environ, start_response)
    except Exception:  # noqa: BLE001 -- a broken team source is an HTTP failure, not a runtime crash
        return json_response(
            start_response,
            "500 Internal Server Error",
            {"error": "Source failed to load; restore service.py over SSH"},
        )


class Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):
        # Query strings can contain flags; retain no request secrets in logs.
        pass


async def console(reader, writer):
    writer.write(b"Pocket Notes read-only training console\nType help for commands.\n$ ")
    await writer.drain()
    try:
        async with asyncio.timeout(30):
            for _ in range(20):
                line = await reader.readline()
                command = line.decode(errors="replace").strip()
                if not line or command == "exit":
                    break
                if command == "help":
                    result = "help | pwd | ls | id | cat flag.txt | exit\n"
                elif command == "pwd":
                    result = "/srv/sandbox\n"
                elif command == "id":
                    result = f"uid={os.getuid()}(notes) gid={os.getgid()}(notes)\n"
                elif command == "ls":
                    result = "flag.txt\n"
                elif command == "cat flag.txt":
                    result = (
                        (SANDBOX / "flag.txt").read_text()
                        if (SANDBOX / "flag.txt").exists()
                        else "Flag not placed yet; retry after checker\n"
                    )
                else:
                    result = "Unknown command. This training console only supports help, pwd, ls, id, cat flag.txt, exit.\n"
                writer.write(result.encode() + b"$ ")
                await writer.drain()
    except (TimeoutError, ConnectionError, ValueError):
        pass
    finally:
        writer.close()
        await writer.wait_closed()


class SSH(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        return username == "operator" and key == asyncssh.read_public_key("/config/own-key.pub")


async def ssh_process(session):
    command = session.command or "/bin/sh -i"
    if command == "systemctl restart notes.service":
        try:
            load_app()
            session.stdout.write(b"Source validated. Pocket Notes reloads service.py for each request.\n")
            session.exit(0)
        except Exception:  # noqa: BLE001 -- report any team-source load failure to the operator
            session.stderr.write(b"Invalid service.py; restore the source before restarting.\n")
            session.exit(1)
        return
    if command.startswith("journalctl "):
        session.stdout.write(b"Pocket Notes practice machine: request payload logging is disabled.\n")
        session.exit(0)
        return
    process = await asyncio.create_subprocess_shell(
        command,
        cwd=SOURCE.parent,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    async def feed():
        try:
            while data := await session.stdin.read(4096):
                process.stdin.write(data)
                await process.stdin.drain()
        except (BrokenPipeError, ConnectionError):
            pass
        finally:
            process.stdin.close()

    async def copy(source, dest):
        while data := await source.read(4096):
            dest.write(data)

    feeder = asyncio.create_task(feed())
    try:
        async with asyncio.timeout(1200):
            await asyncio.gather(
                copy(process.stdout, session.stdout),
                copy(process.stderr, session.stderr),
                process.wait(),
            )
        session.exit(process.returncode)
    finally:
        feeder.cancel()
        if process.returncode is None:
            process.kill()
            await process.wait()


async def main():
    initialize()
    server = make_server("0.0.0.0", 8080, application, server_class=Server, handler_class=QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    tcp = None
    if os.getenv("LAB_SSH") != "1":
        tcp = await asyncio.start_server(console, "0.0.0.0", 9001, limit=4096)
    ssh = None
    if os.getenv("LAB_SSH") == "1":
        ssh = await asyncssh.create_server(
            SSH,
            "0.0.0.0",
            2222,
            server_host_keys=["/config/host-key"],
            sftp_factory=lambda channel: asyncssh.SFTPServer(channel, chroot=str(ROOT)),
            process_factory=ssh_process,
            encoding=None,
        )
    print(
        json.dumps(
            {
                "ready": True,
                "team": os.getenv("LAB_TEAM"),
                "http": 8080,
                "console": bool(tcp),
                "ssh": bool(ssh),
            }
        ),
        flush=True,
    )
    try:
        await asyncio.Event().wait()
    finally:
        if tcp:
            tcp.close()
        if ssh:
            ssh.close()
        server.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
