"""Own-service operations; explicit scope, pinned SSH host keys, fixed commands."""

import asyncio
import hashlib
import re
from contextlib import asynccontextmanager
from pathlib import PurePosixPath

import asyncssh
from sqlalchemy import select

from .config import clock, settings
from .db import DB, Document, now
from .network import gate, validate_address
from .security import decrypt


def relative_path(value):
    path = PurePosixPath(value)
    if (
        not re.fullmatch(r"[a-zA-Z0-9_./-]{1,180}", value)
        or path.is_absolute()
        or ".." in path.parts
        or str(path) != value
        or any(p.startswith(".") for p in path.parts)
    ):
        raise ValueError("Invalid service-relative file path")
    if path.name in {
        "authorized_keys",
        "authorized_keys2",
        "sshd_config",
        "ssh_config",
        "nftables.conf",
        "iptables.rules",
    }:
        raise ValueError("Organizer access and firewall files are protected")
    return str(path)


def source_root(service):
    root = service.body.get("source_root", "")
    if (
        not root.startswith("/")
        or root in ("/", "/etc", "/root", "/home")
        or ".." in PurePosixPath(root).parts
    ):
        raise ValueError("Configure a dedicated absolute source_root for this service")
    if any(
        root == p or root.startswith(p + "/")
        for p in ["/etc/ssh", "/etc/sudoers", "/etc/iptables", "/proc", "/sys", "/dev", "/run", "/boot"]
    ):
        raise ValueError("Protected system path")
    if ".ssh" in PurePosixPath(root).parts:
        raise ValueError("SSH access files are protected")
    return root.rstrip("/")


@asynccontextmanager
async def ssh_connection(service):
    cfg = settings()
    ssh = service.body.get("ssh", {})
    host, port = ssh.get("host", ""), int(ssh.get("port", 22))
    validate_address(host, port, "ssh", cfg)
    await gate.reserve(cfg)
    hostkey = ssh.get("host_key", "")
    if not hostkey.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
        raise ValueError("Pinned SSH public host key is required")
    with DB() as db:
        secret = db.scalar(
            select(Document).where(Document.kind == "secrets", Document.name == ssh.get("key_secret", ""))
        )
    if not secret or secret.body.get("type") != "ssh-key":
        raise ValueError("Dedicated SSH key secret required")
    key = asyncssh.import_private_key(decrypt(secret.body["ciphertext"]))
    known_hosts = asyncssh.import_known_hosts(f"[{host}]:{port} {hostkey}\n{host} {hostkey}\n")
    task = asyncio.current_task()
    gate.active.add(task)
    try:
        async with asyncio.timeout(20):
            async with asyncssh.connect(
                host,
                port,
                username=ssh.get("username", ""),
                client_keys=[key],
                known_hosts=known_hosts,
                config=None,
                agent_path=None,
                login_timeout=5,
                connect_timeout=cfg.timeout,
            ) as conn:
                yield conn
    finally:
        gate.active.discard(task)


async def admin_operation(service, operation):
    commands = {
        "telemetry": "LC_ALL=C sh -c 'date -u; uptime; free -b; df -k /; ps -eo pid,comm,pcpu,pmem --sort=-pcpu | head -n 16'",
        "containers": "docker ps --no-trunc --format '{{json .}}'",
        "logs": "journalctl --no-pager -n 100 -o short-iso",
    }
    unit = service.body.get("unit", "")
    if operation in ("service-logs", "restart"):
        if not re.fullmatch(r"[A-Za-z0-9_@.-]{1,80}\.service", unit) or unit.startswith("-"):
            raise ValueError("Configure a valid systemd service unit")
        commands["service-logs"] = "journalctl --no-pager -n 100 -o short-iso -u " + unit
        commands["restart"] = "systemctl restart " + unit
    if operation not in commands:
        raise ValueError("Unknown administrative operation")
    async with ssh_connection(service) as conn:
        async with conn.create_process(commands[operation], encoding="utf-8") as process:

            async def read(stream):
                result = ""
                while chunk := await stream.read(4096):
                    result += chunk
                    if len(result) > 262144:
                        raise ValueError("Remote output exceeds limit")
                return result

            out, err = await asyncio.gather(read(process.stdout), read(process.stderr))
            await process.wait_closed()
    from .redaction import redact

    return {"stdout": redact(out), "stderr": redact(err), "exit_code": process.exit_status}


async def read_source(service, path):
    path = relative_path(path)
    root = source_root(service)
    async with ssh_connection(service) as conn:
        async with conn.start_sftp_client() as sftp:
            real_root = str(await sftp.realpath(root))
            real = str(await sftp.realpath(root + "/" + path))
            if not real.startswith(real_root + "/"):
                raise ValueError("Source symlink escapes configured root")
            async with sftp.open(real, "r") as f:
                data = await f.read(262145)
            if len(data.encode()) > 262144:
                raise ValueError("Source exceeds 256 KiB")
            return data


async def write_source(service, path, expected, content):
    path = relative_path(path)
    if len(content.encode()) > 262144:
        raise ValueError("Source exceeds 256 KiB")
    root = source_root(service)
    async with ssh_connection(service) as conn:
        async with conn.start_sftp_client() as sftp:
            real_root = str(await sftp.realpath(root))
            real = str(await sftp.realpath(root + "/" + path))
            if not real.startswith(real_root + "/"):
                raise ValueError("Source symlink escapes configured root")
            attrs = await sftp.stat(real)
            async with sftp.open(real, "r") as f:
                current = await f.read(262145)
            if current != expected:
                raise ValueError("Source changed; reload before deploying")
            temporary = real + ".adcc-" + str(int(now() * 1000))
            try:
                async with sftp.open(temporary, "x") as f:
                    await f.write(content)
                if attrs.permissions is not None:
                    await sftp.chmod(temporary, attrs.permissions & 0o777)
                await sftp.posix_rename(temporary, real)
            finally:
                try:
                    await sftp.remove(temporary)
                except asyncssh.SFTPNoSuchFile:
                    pass


async def integrity_check(service):
    paths = service.body.get("integrity_paths", [])
    if not isinstance(paths, list) or len(paths) > 20:
        raise ValueError("Integrity paths must be a list of at most 20 relative files")
    changes = []
    for path in paths:
        content = await read_source(service, path)
        digest = hashlib.sha256(content.encode()).hexdigest()
        key = f"{service.id}:{path}"
        with DB.begin() as db:
            old = db.scalar(select(Document).where(Document.kind == "integrity", Document.name == key))
            previous = old.body.get("digest") if old else None
            record = {
                "digest": digest,
                "round": clock()["round"],
                "checked": now(),
                "previous": previous,
                "changed": previous is not None and previous != digest,
            }
            if old:
                old.body = record
            else:
                db.add(Document(kind="integrity", name=key, body=record))
            changes.append({"path": path, **record})
    return changes
