"""Authenticated Unix-socket capabilities for offline workers. No Docker socket or host shell is exposed."""

import asyncio
import base64
import hmac
import json
import os
import secrets
import stat
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .config import clock, settings
from .db import DATA
from .network import BudgetExhausted, gate


@dataclass
class Capability:
    run_id: int
    token: str
    round: int
    mode: str
    limit: int
    target: dict | None = None
    requests: int = 0
    preparation: bool = False
    scanner: bool = False
    expires: float = 0
    semaphore: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(2))


class ScriptBridge:
    def __init__(self):
        self.root = Path(os.getenv("CENTER_RPC_DIR", str(DATA / "rpc"))).resolve()
        self.socket = self.root / "dispatch.sock"
        self.server = None
        self.capabilities = {}
        self.leases = {}
        self.connections = 0
        self.tasks = set()
        self.metrics = Counter()

    async def start(self):
        self.root.mkdir(parents=True, exist_ok=True, mode=0o755)
        if self.socket.exists():
            if not stat.S_ISSOCK(self.socket.stat().st_mode):
                raise RuntimeError("RPC path is not a socket")
            self.socket.unlink()
        self.server = await asyncio.start_unix_server(self.handle, str(self.socket), limit=98304, backlog=16)
        self.socket.chmod(0o666)

    async def close(self):
        self.capabilities.clear()
        self.leases.clear()
        if self.server:
            self.server.close()
            await self.server.wait_closed()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.socket.unlink(missing_ok=True)
        self.server = None

    def issue(self, rid, target=None, preparation=False, scanner=False):
        cfg = settings()
        current = clock(cfg)
        if not self.server:
            raise ValueError("Scoped network bridge is unavailable")
        if (
            cfg.mode != "live"
            or cfg.emergency
            or (not preparation and (not current["running"] or current.get("stale")))
        ):
            raise ValueError("Scoped script networking requires an active, synchronized live round")
        if preparation and not target:
            raise ValueError("Preparation PoCs require a pinned target")
        cap = Capability(
            rid,
            secrets.token_urlsafe(32),
            current["round"],
            cfg.mode,
            600
            if scanner
            else (min(cfg.network_requests_per_run, 16) if preparation else cfg.network_requests_per_run),
            target=target,
            preparation=preparation,
            scanner=scanner,
            expires=time.monotonic() + (120 if scanner else 30) if preparation else 0,
        )
        if target:
            key = (target["host"], target["port"])
            if key in self.leases:
                raise ValueError("Target is leased by another active run")
            self.leases[key] = cap.token
        self.capabilities[cap.token] = cap
        return cap

    def revoke(self, token):
        self.capabilities.pop(token, None)
        for key in [k for k, v in self.leases.items() if v == token]:
            self.leases.pop(key, None)

    def mount(self):
        volume = os.getenv("CENTER_RPC_VOLUME", "")
        if volume:
            return f"type=volume,src={volume},dst=/run/adcc,readonly", "/run/adcc/dispatch.sock"
        return f"type=bind,src={self.socket},dst=/run/adcc-rpc.sock,readonly", "/run/adcc-rpc.sock"

    async def dispatch(self, message):
        token = message.get("token", "")
        cap = self.capabilities.get(token)
        if not cap or not hmac.compare_digest(cap.token, token):
            raise ValueError("Invalid or revoked run capability")
        cfg, current = settings(), clock()
        if (
            cfg.emergency
            or cfg.mode != cap.mode
            or (cap.preparation and time.monotonic() >= cap.expires)
            or (
                not cap.preparation
                and (current.get("stale") or not current["running"] or current["round"] != cap.round)
            )
        ):
            raise ValueError("Run capability expired at the round boundary or policy changed")
        if cap.requests >= cap.limit:
            raise ValueError("Run request budget exhausted")
        cap.requests += 1
        self.metrics["requests"] += 1
        async with cap.semaphore:
            operation = message.get("operation")
            from .network import validate_address, validate_url

            if operation == "http":
                from urllib.parse import urlsplit

                validate_url(message.get("url", ""), cfg, method=str(message.get("method", "GET")).upper())
                parsed = urlsplit(message["url"])
                requested = (parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
            elif operation == "tcp":
                requested = (message.get("host"), int(message.get("port", 0)))
                validate_address(*requested, "automation", cfg)
            else:
                raise ValueError("Unknown scoped operation")
            holder = self.leases.get(requested)
            if holder and holder != cap.token:
                raise ValueError("Target is leased by another active run")
            if cap.target is None:
                cap.target = {"host": requested[0], "port": requested[1]}
                self.leases[requested] = cap.token

            if cap.target:
                if operation == "http":
                    from urllib.parse import urlsplit

                    address = urlsplit(message.get("url", ""))
                    host, port = address.hostname, address.port or (443 if address.scheme == "https" else 80)
                else:
                    host, port = message.get("host"), int(message.get("port", 0))
                if host != cap.target["host"] or port != cap.target["port"]:
                    raise ValueError("This campaign run is restricted to its leased target")
            if operation == "http":
                method = str(message.get("method", "GET")).upper()
                if method not in (("GET", "POST", "HEAD", "OPTIONS") if cap.scanner else ("GET", "POST")):
                    raise ValueError("Only GET and POST are enabled for script HTTP requests")
                headers = message.get("headers", {})
                if (
                    not isinstance(headers, dict)
                    or len(headers) > 20
                    or not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items())
                ):
                    raise ValueError("Invalid HTTP headers")
                raw = (
                    base64.b64decode(message.get("content_b64", ""), validate=True)
                    if "content_b64" in message
                    else None
                )
                response = await gate.details(
                    method, message["url"], body=message.get("json"), headers=headers, content=raw
                )
                return {
                    "status": response.status,
                    "headers": response.headers,
                    "body_b64": base64.b64encode(response.data).decode(),
                }
            if operation == "tcp":
                payload = base64.b64decode(message.get("payload_b64", ""), validate=True)
                data = await gate.tcp_exchange(
                    message["host"], int(message["port"]), payload, int(message.get("max_bytes", 65536))
                )
                return {"data_b64": base64.b64encode(data).decode()}
            raise ValueError("Unknown scoped network operation")

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        if self.connections >= 16:
            writer.close()
            return
        self.connections += 1
        self.tasks.add(task)
        try:
            async with asyncio.timeout(30):
                line = await asyncio.wait_for(reader.readline(), 3)
                if not line or len(line) > 98304:
                    raise ValueError("RPC request exceeds its budget")
                request = json.loads(line)
                if not isinstance(request, dict):
                    raise ValueError("RPC request must be an object")
                try:
                    result = {"ok": True, "result": await self.dispatch(request)}
                except BudgetExhausted as exc:
                    result = {
                        "ok": False,
                        "error": "Request budget exhausted; not dispatched",
                        "retry_after": exc.retry_after,
                    }
                except Exception as exc:
                    self.metrics["denied_or_failed"] += 1
                    result = {"ok": False, "error": type(exc).__name__ + ": scoped request denied or failed"}
                writer.write(json.dumps(result).encode() + b"\n")
                await writer.drain()
        except (ValueError, TimeoutError, ConnectionError):
            self.metrics["invalid"] += 1
        finally:
            self.connections -= 1
            self.tasks.discard(task)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1)
            except (TimeoutError, ConnectionError):
                pass


bridge = ScriptBridge()
