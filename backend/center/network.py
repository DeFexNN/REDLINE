"""Central egress authority: game destinations and the organizer API are separate capabilities."""

import asyncio
import ipaddress
import json
import math
import socket
import ssl
import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpcore
import httpx
from sqlalchemy import select

from .config import settings
from .db import DB, Document
from .security import decrypt


class ScopeError(ValueError):
    pass


class BudgetExhausted(ScopeError):
    """A local refusal: no HTTP request has been dispatched."""

    def __init__(self, retry_after):
        self.retry_after = max(1, math.ceil(retry_after))
        super().__init__("Local request budget exhausted; request was not sent")


class OfficialHTTPError(ScopeError):
    def __init__(self, status, retry_after=None):
        self.status = status
        self.retry_after = retry_after
        super().__init__(f"Official API HTTP {status}")


def origin_of(url):
    p = urlsplit(url)
    if (
        p.scheme not in ("http", "https")
        or not p.hostname
        or p.username is not None
        or p.password is not None
        or "%" in p.netloc
        or p.fragment
        or any(ord(c) < 32 for c in url)
    ):
        raise ScopeError("Invalid scoped URL")
    try:
        if not 1 <= (p.port or (443 if p.scheme == "https" else 80)) <= 65535:
            raise ValueError("Invalid port")
    except ValueError as exc:
        raise ScopeError("Invalid URL port") from exc
    return f"{p.scheme}://{p.netloc}"


def official_origins(cfg):
    values = {cfg.base_url.rstrip("/")} if cfg.base_url else set()
    values.update(ep.origin.rstrip("/") for ep in cfg.endpoints.values() if ep.origin)
    return values


def endpoint_url(cfg, ep):
    return (ep.origin or cfg.base_url).rstrip("/") + ep.path + ("?" + ep.query if ep.query else "")


def safe_ip(value):
    address = ipaddress.ip_address(value)
    check = (
        address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address
    )
    if check.is_multicast or check.is_unspecified or check.is_link_local:
        raise ScopeError("Unsafe address class")
    return address


def organizer_ip(value, cfg):
    address = ipaddress.ip_address(value)
    if any(address in ipaddress.ip_network(c) for c in cfg.official_cidrs):
        return True
    for origin in official_origins(cfg):
        try:
            if address == ipaddress.ip_address(urlsplit(origin).hostname or ""):
                return True
        except ValueError:
            continue
    return False


def validate_ip(value, cfg, official=False):
    address = safe_ip(value)
    cidrs = (cfg.official_cidrs or cfg.allowed_cidrs) if official else cfg.allowed_cidrs
    if not any(address in ipaddress.ip_network(c) for c in cidrs):
        raise ScopeError("Address outside configured scope")
    if not official and (
        organizer_ip(value, cfg) or any(address in ipaddress.ip_network(c) for c in cfg.protected_cidrs)
    ):
        raise ScopeError("Organizer/protected infrastructure is unavailable to game automations")
    return address


def validate_url(url, cfg, official=False, method="GET"):
    origin = origin_of(url)
    p = urlsplit(url)
    if cfg.mode != "live" or cfg.emergency:
        raise ScopeError("Live network is disabled")
    if official:
        allowed = set(cfg.official_origins or cfg.allowed_origins)
        if origin not in official_origins(cfg) or origin not in allowed:
            raise ScopeError("Official API origin has not been explicitly allowed")
        matching = [
            ep for ep in cfg.endpoints.values() if endpoint_url(cfg, ep) == url and ep.method == method
        ]
        if not matching:
            raise ScopeError("Only documented, configured API paths and methods are allowed")
        if not cfg.api_verified or not cfg.docs_url:
            raise ScopeError("Official API documentation and verification are required")
    else:
        service_allowed = any(
            rule.protocol == p.scheme and rule.port == (p.port or (443 if p.scheme == "https" else 80))
            for rule in cfg.game_services
        )
        if (origin not in cfg.allowed_origins and not service_allowed) or origin in official_origins(cfg):
            raise ScopeError("Outside game scope or protected organizer origin")
    try:
        validate_ip(p.hostname or "", cfg, official)
    except ValueError as exc:
        if isinstance(exc, ScopeError):
            raise
        if not official or not cfg.official_cidrs:
            raise ScopeError("Game URLs require IP literals; API DNS requires pinned allowed CIDRs") from exc
    return url


def validate_address(host, port, purpose, cfg):
    validate_ip(host, cfg)
    explicit = any(a.host == host and a.port == port and a.purpose == purpose for a in cfg.allowed_tcp)
    service = purpose == "automation" and any(rule.port == port for rule in cfg.game_services)
    if not explicit and not service:
        raise ScopeError("TCP endpoint not allowlisted for this purpose")
    if cfg.mode != "live" or cfg.emergency:
        raise ScopeError("Live network disabled")


class PinnedBackend(httpcore.AnyIOBackend):
    """Validate DNS answers, then connect to a literal IP. HTTP Host/TLS SNI retain the original hostname."""

    def __init__(self, cfg, official):
        self.cfg, self.official = cfg, official

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            addresses = [str(ipaddress.ip_address(host))]
        except ValueError:
            if not self.official:
                raise ScopeError("DNS is unavailable to game scripts")
            async with asyncio.timeout(self.cfg.timeout):
                answers = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = sorted({entry[4][0] for entry in answers}, key=lambda ip: (":" in ip, ip))
            if not addresses:
                raise ScopeError("API hostname has no address")
        for address in addresses:
            validate_ip(address, self.cfg, self.official)
        # Never let a downstream library re-resolve the hostname.
        return await super().connect_tcp(addresses[0], port, timeout, local_address, socket_options)


class PinnedTransport(httpx.AsyncHTTPTransport):
    def __init__(self, cfg, official):
        super().__init__(trust_env=False, retries=0)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl.create_default_context(),
            network_backend=PinnedBackend(cfg, official),
            max_connections=4,
            max_keepalive_connections=0,
            retries=0,
        )


@dataclass
class NetworkResult:
    status: int
    data: bytes
    headers: dict
    set_cookies: list[str] = field(default_factory=list)


class Gate:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.calls, self.api_calls = deque(), deque()
        self.active = set()

    async def discovery_connection(self, host, port, permit, timeout, tls=None):
        """Temporary IP-only bootstrap capability, independent of game/API activation."""
        address = safe_ip(host)
        if (
            str(address) not in permit.hosts
            or host in permit.denied
            or any(address in ipaddress.ip_network(c) for c in permit.excluded)
            or not 1 <= port <= 65535
            or port not in permit.allowed_ports
        ):
            raise ScopeError("Address outside this discovery request")
        async with asyncio.timeout(timeout):
            return await asyncio.open_connection(host, port, ssl=tls)

    async def reserve(self, cfg, official=False):
        async with self.lock:
            calls = self.api_calls if official else self.calls
            current = time.monotonic()
            while calls and calls[0] <= current - 60:
                calls.popleft()
            limit = cfg.official_requests_per_minute if official else cfg.requests_per_minute
            if not official and limit == 0:
                calls.clear()
                return
            if limit and len(calls) >= limit:
                raise BudgetExhausted(calls[0] + 60 - current)
            if official and calls:
                delay = max(0, cfg.official_min_interval_ms / 1000 - (current - calls[-1]))
                if delay:
                    await asyncio.sleep(delay)
                    current = time.monotonic()
            calls.append(current)

    async def cancel_all(self):
        current = asyncio.current_task()
        tasks = [t for t in self.active if t is not current]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def request(self, method, url, body=None, official=False, auth_secret=""):
        result = await self.details(method, url, body, official, auth_secret)
        return result.status, result.data

    async def details(
        self, method, url, body=None, official=False, auth_secret="", headers=None, content=None
    ):
        task = asyncio.current_task()
        self.active.add(task)
        try:
            cfg = settings()
            validate_url(url, cfg, official, method)
            outgoing = dict(headers or {})
            forbidden = {
                "host",
                "content-length",
                "transfer-encoding",
                "connection",
                "proxy-authorization",
                "proxy-connection",
            }
            if any(
                k.lower() in forbidden or any(ord(c) < 32 for c in k + str(v)) for k, v in outgoing.items()
            ):
                raise ScopeError("Unsafe request header")
            if auth_secret or (official and cfg.auth != "none"):
                secret_name = cfg.token_secret if official else auth_secret
                with DB() as db:
                    secret = db.scalar(
                        select(Document).where(Document.kind == "secrets", Document.name == secret_name)
                    )
                if not secret or secret.body.get("type", "token") not in ("token", "official-token"):
                    raise ScopeError("Token secret not configured")
                if not official and (
                    secret_name == cfg.token_secret or secret.body.get("type") == "official-token"
                ):
                    raise ScopeError("Official credentials are not available to game requests")
                value = decrypt(secret.body["ciphertext"])
                if any(ord(c) < 32 or ord(c) == 127 for c in value):
                    raise ScopeError(
                        "Token contains HTTP-unsafe control characters; clarify its exact format"
                    )
                outgoing[cfg.auth_header if official else "Authorization"] = (
                    "Bearer " if not official or cfg.auth == "bearer" else ""
                ) + value
            if body is not None and len(json.dumps(body).encode()) > 65536:
                raise ScopeError("Request body exceeds 64 KiB")
            if content is not None and len(content) > 65536:
                raise ScopeError("Request content exceeds 64 KiB")
            await self.reserve(cfg, official)
            if settings().emergency:
                raise ScopeError("Emergency Stop is active")
            transport = PinnedTransport(cfg, official)
            async with httpx.AsyncClient(
                transport=transport, timeout=cfg.timeout, follow_redirects=False, trust_env=False
            ) as client:
                async with client.stream(
                    method, url, json=body, content=content, headers=outgoing
                ) as response:
                    data = bytearray()
                    async for chunk in response.aiter_bytes():
                        data.extend(chunk)
                        if len(data) > 1048576:
                            raise ScopeError("Response exceeds 1 MiB")
                    if official and 300 <= response.status_code < 400:
                        raise ScopeError("Official API redirects are blocked")
                    safe_headers = {
                        k: v
                        for k, v in response.headers.items()
                        if (
                            not official
                            and k.lower()
                            not in {
                                "connection",
                                "transfer-encoding",
                                "content-encoding",
                                "content-length",
                                "keep-alive",
                                "proxy-authenticate",
                                "proxy-authorization",
                                "trailer",
                                "upgrade",
                            }
                        )
                        or k.lower()
                        in {
                            "content-type",
                            "date",
                            "retry-after",
                            "set-cookie",
                            "location",
                            "server",
                            "x-powered-by",
                            "content-security-policy",
                            "strict-transport-security",
                            "x-content-type-options",
                            "x-frame-options",
                            "referrer-policy",
                            "permissions-policy",
                            "x-aspnet-version",
                            "x-generator",
                            "via",
                        }
                    }
                    return NetworkResult(
                        response.status_code,
                        bytes(data),
                        safe_headers,
                        response.headers.get_list("set-cookie"),
                    )
        finally:
            self.active.discard(task)

    async def tcp_exchange(self, host, port, payload, max_bytes=65536):
        cfg = settings()
        validate_address(host, port, "automation", cfg)
        if len(payload) > 65536 or not 1 <= max_bytes <= 65536:
            raise ScopeError("TCP payload/read limit exceeded")
        await self.reserve(cfg)
        task = asyncio.current_task()
        self.active.add(task)
        writer = None
        response = bytearray()
        try:
            try:
                async with asyncio.timeout(cfg.timeout):
                    reader, writer = await asyncio.open_connection(host, port)
                    if payload:
                        writer.write(payload)
                        await writer.drain()
                    while len(response) < max_bytes:
                        read = reader.read(max_bytes - len(response))
                        if response:
                            try:
                                chunk = await asyncio.wait_for(read, 0.5)
                            except TimeoutError:
                                break
                        else:
                            chunk = await read
                        if not chunk:
                            break
                        response.extend(chunk)
            except TimeoutError:
                if not response:
                    raise
            return bytes(response)
        finally:
            if writer:
                writer.close()
                await writer.wait_closed()
            self.active.discard(task)


gate = Gate()


def mapped(data, path):
    for key in path.split(".") if path else []:
        data = data[int(key)] if isinstance(data, list) else data[key]
    return data


async def official_request(name, body=None):
    cfg = settings()
    ep = cfg.endpoints.get(name)
    if not ep or not ep.path or not (ep.origin or cfg.base_url):
        raise ScopeError("Endpoint has not been configured")
    if ep.request_template is not None:
        original = body

        def template(value):
            if value == "$flag":
                if not isinstance(original, dict) or ep.flag_field not in original:
                    raise ScopeError("Flag is missing from request data")
                return original[ep.flag_field]
            if value == "$data":
                return original
            if isinstance(value, dict):
                return {k: template(v) for k, v in value.items()}
            if isinstance(value, list):
                return [template(v) for v in value]
            return value

        body = template(ep.request_template)
    result = await gate.details(ep.method, endpoint_url(cfg, ep), body, official=True)
    if result.status >= 400:
        raise OfficialHTTPError(result.status, result.headers.get("retry-after"))
    value = mapped(json.loads(result.data), ep.result_path)
    if ep.field_map:

        def record(item):
            return {name: mapped(item, path) for name, path in ep.field_map.items()}

        value = [record(item) for item in value] if isinstance(value, list) else record(value)
    return value
