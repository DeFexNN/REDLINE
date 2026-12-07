"""IP/CIDR bootstrap discovery with a temporary, bounded connection capability."""

import asyncio
import errno
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from .config import Settings, settings
from .db import DB, Document, now, serialize
from .network import gate, official_origins, origin_of, safe_ip
from .operations import event
from .port_profiles import TOP_TCP_PORTS
from .redaction import redact
from .security import allowed, require

router = APIRouter(prefix="/api/preparation/network")
tasks = {}
CONCURRENCY = 96
CONNECT_TIMEOUT = 0.35
SCAN_SECONDS = 90
CONNECTIONS_PER_SECOND = 3000
MAX_OPEN_PORTS = 128
IDENTIFY_SECONDS = 5


class ScanInput(BaseModel):
    scope: str = Field(min_length=1, max_length=4096)
    ports: str = Field(default="", max_length=4096)
    exclude_cidrs: list[str] = Field(default_factory=list, max_length=64)
    official_urls: list[str] = Field(default_factory=list, max_length=2)
    check_services: bool = False
    native_tools: bool = False


def parse_ports(value):
    if not value.strip():
        return TOP_TCP_PORTS
    ports = {}
    for entry in re.split(r"[\s,;]+", value.strip()):
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", entry)
        if not match:
            raise ValueError("Порти: числа або діапазони, наприклад 22,80,443,8000-9000")
        first = int(match[1])
        last = int(match[2]) if match[2] else first
        if not 1 <= first <= last <= 65535:
            raise ValueError("Порти мають бути від 1 до 65535; початок діапазону — не більший за кінець")
        ports.update(dict.fromkeys(range(first, last + 1)))
    return tuple(ports)


def expand_scope(value):
    hosts = set()
    for entry in re.split(r"[\s,;]+", value.strip()):
        if not entry:
            continue
        network = ipaddress.ip_network(entry, strict=False)
        if network.num_addresses > 256:
            raise ValueError("За один запуск — до 256 адрес (IPv4 /24 або менша мережа)")
        for address in network.hosts():
            safe_ip(str(address))
            if address.is_reserved or str(address) == "255.255.255.255":
                raise ValueError("Цей клас адрес не підтримується")
            hosts.add(str(address))
        if len(hosts) > 256:
            raise ValueError("За один запуск — до 256 адрес")
    if not hosts:
        raise ValueError("Введи IP або CIDR")
    return sorted(
        hosts, key=lambda host: (ipaddress.ip_address(host).version, int(ipaddress.ip_address(host)))
    )


async def exclusions(body, cfg):
    networks = [
        ipaddress.ip_network(v, strict=False)
        for v in [
            *cfg.protected_cidrs,
            *cfg.official_cidrs,
            *body.exclude_cidrs,
            *os.getenv("CENTER_DISCOVERY_EXCLUDE_CIDRS", "").split(),
        ]
    ]
    api_ips = set()
    for url in [*official_origins(cfg), *body.official_urls]:
        origin_of(url)
        host = urlsplit(url).hostname
        try:
            api_ips.add(str(safe_ip(host)))
        except ValueError:
            try:
                async with asyncio.timeout(3):
                    answers = await asyncio.get_running_loop().getaddrinfo(
                        host, None, type=socket.SOCK_STREAM
                    )
            except (OSError, TimeoutError) as exc:
                raise ValueError("Не вдалося визначити IP офіційного API; перевір URL або його CIDR") from exc
            api_ips.update(str(safe_ip(answer[4][0])) for answer in answers)
    networks += [ipaddress.ip_network(ip) for ip in api_ips]
    # The coordinator itself is never a game target.
    try:
        async with asyncio.timeout(2):
            local = await asyncio.get_running_loop().getaddrinfo(socket.gethostname(), None)
        networks += [ipaddress.ip_network(answer[4][0]) for answer in local]
    except (OSError, TimeoutError):
        pass
    return networks, sorted(api_ips)


def blocked(host, networks):
    return any(ipaddress.ip_address(host) in network for network in networks)


async def close(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 0.2)
    except (OSError, TimeoutError):
        pass


async def fingerprint(host, port, permit):
    result = {
        "host": host,
        "port": port,
        "protocol": "tcp",
        "purpose": "automation",
        "product": "",
        "version": "",
        "banner": "",
        "title": "",
    }
    writer = None
    try:
        async with asyncio.timeout(2):
            reader, writer = await gate.discovery_connection(host, port, permit, 0.7)
            try:
                banner = await asyncio.wait_for(reader.read(2048), 0.15)
            except TimeoutError:
                banner = b""
            if banner:
                text = banner.decode("utf-8", errors="replace")
                result["banner"] = redact(re.sub(r"[\x00-\x1f\x7f]", " ", text))[:200]
                if banner.startswith(b"SSH-"):
                    match = re.search(r"(OpenSSH|Dropbear)[_/]([A-Za-z0-9.+-]+)", text, re.I)
                    result.update(
                        purpose="ssh", product=match[1] if match else "SSH", version=match[2] if match else ""
                    )
                return result
            host_header = f"[{host}]" if ":" in host else host
            request = f"GET / HTTP/1.0\r\nHost: {host_header}:{port}\r\nConnection: close\r\n\r\n".encode()
            for secure in (False, True):
                if secure:
                    await close(writer)
                    writer = None
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE  # metadata only; no credentials or application data
                    reader, writer = await gate.discovery_connection(host, port, permit, 0.7, context)
                writer.write(request)
                await writer.drain()

                async def headers():
                    data = bytearray()
                    while len(data) < 16384 and b"\r\n\r\n" not in data:
                        chunk = await reader.read(min(4096, 16384 - len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                        if len(data) >= 5 and not data.startswith(b"HTTP/"):
                            break
                    return bytes(data)

                try:
                    data = await asyncio.wait_for(headers(), 0.6)
                except (OSError, TimeoutError):
                    data = b""
                if data.startswith(b"HTTP/"):
                    headers, _, content = data.partition(b"\r\n\r\n")
                    from .fingerprinting import http_identity

                    identity = http_identity(headers, content)
                    result.update(protocol="https" if secure else "http")
                    identity["technologies"] = [
                        {k: redact(v) for k, v in tech.items()} for tech in identity["technologies"]
                    ]
                    result.update(
                        {
                            key: redact(value) if isinstance(value, str) else value
                            for key, value in identity.items()
                        }
                    )
                    return result
    except (OSError, TimeoutError, ValueError):
        pass
    finally:
        if writer:
            await close(writer)
    return result


class Inventory:
    def __init__(self, hosts, excluded, ports=None):
        self.hosts, self.excluded = tuple(hosts), tuple(str(n) for n in excluded)
        self.ports = tuple(ports) if ports is not None else TOP_TCP_PORTS
        self.allowed_ports = frozenset(self.ports)
        self.denied = set()
        self.open = {}
        self.alive = set()
        self.completed = 0
        self.total = len(hosts) * len(self.ports)
        self.phase = "quick"
        self.due = time.monotonic()
        self.capped = False

    async def probe(self, host, port):
        if host in self.denied or self.capped:
            return
        due = self.due
        self.due = max(due, time.monotonic()) + 1 / CONNECTIONS_PER_SECOND
        await asyncio.sleep(max(0, due - time.monotonic()))
        writer = None
        try:
            _, writer = await gate.discovery_connection(host, port, self, CONNECT_TIMEOUT)
            self.alive.add(host)
            self.open[(host, port)] = {"host": host, "port": port, "protocol": "tcp", "purpose": "automation"}
            # The cap keeps what was already found instead of failing the whole batch.
            if len(self.open) >= MAX_OPEN_PORTS:
                self.capped = True
        except OSError as exc:
            if exc.errno == errno.ENETUNREACH:
                raise ValueError(
                    "REDLINE не має мережевого доступу до полігона. Перевір підключення контейнера."
                ) from exc
            if exc.errno == errno.ECONNREFUSED:
                self.alive.add(host)
        except TimeoutError:
            pass
        finally:
            self.completed += 1
            if writer:
                await close(writer)

    async def pool(self, entries, callback):
        iterator = iter(entries)

        async def worker():
            for item in iterator:
                await callback(*item)

        async with asyncio.TaskGroup() as group:
            for _ in range(CONCURRENCY):
                group.create_task(worker())

    async def identify(self):
        async def inspect(host, port):
            self.open[(host, port)] = await fingerprint(host, port, self)

        await self.pool([key for key, value in self.open.items() if "banner" not in value], inspect)

    async def identify_bounded(self, seconds=IDENTIFY_SECONDS):
        """Identification is metadata only: a slow banner must not discard found ports."""
        self.phase = "identify"
        try:
            async with asyncio.timeout(seconds):
                await self.identify()
        except TimeoutError:
            pass

    async def run(self):
        initial = self.ports[:6]
        await self.pool(((host, port) for host in self.hosts for port in initial), self.probe)
        if not self.capped:
            # Filtered common ports do not prove a host is absent. Keep every
            # requested host; the overall deadline still bounds the scan.
            alive = list(self.hosts)
            self.total = self.completed + len(alive) * (len(self.ports) - len(initial))
            self.phase = "ports"
            await self.pool(
                ((host, port) for host in alive for port in self.ports[len(initial) :]), self.probe
            )
        if self.capped:
            self.total = self.completed
        await self.identify_bounded()


def register(found, excluded, api_ips, actor):
    cfg = settings()
    networks = [ipaddress.ip_network(c) for c in [*cfg.protected_cidrs, *cfg.official_cidrs, *excluded]]
    found = [item for item in found if not blocked(item["host"], networks)]
    value = cfg.model_dump()
    value["allowed_cidrs"] = sorted(
        set(cfg.allowed_cidrs) | {str(ipaddress.ip_network(i["host"])) for i in found}
    )
    value["official_cidrs"] = sorted(
        set(cfg.official_cidrs) | {str(ipaddress.ip_network(ip)) for ip in api_ips}
    )
    value["protected_cidrs"] = sorted(set(cfg.protected_cidrs) | set(excluded))
    services = list(value["game_services"])
    origins = set(value["allowed_origins"])
    tcp = {(a["host"], a["port"], a["purpose"]): a for a in value["allowed_tcp"]}
    own = set(os.getenv("CENTER_DISCOVERY_OWN_HOSTS", "").split())
    with DB() as db:
        for service in db.scalars(select(Document).where(Document.kind == "services")):
            own.add(service.body.get("ssh", {}).get("host"))
            own.add(urlsplit(service.body.get("url", "")).hostname)
    targets = []
    for item in found:
        host, port, protocol = item["host"], item["port"], item["protocol"]
        if protocol in ("http", "https"):
            address = f"[{host}]" if ":" in host else host
            origins.add(f"{protocol}://{address}:{port}")
        else:
            address = {"host": host, "port": port, "purpose": item["purpose"]}
            tcp[(host, port, item["purpose"])] = address
        if item["purpose"] == "ssh":
            continue
        rule = next((s for s in services if s["protocol"] == protocol and s["port"] == port), None)
        if rule is None:
            name = f"{protocol}-{port}"
            while any(s["name"] == name for s in services):
                name += "-auto"
            rule = {"name": name, "protocol": protocol, "port": port}
            services.append(rule)
        if host not in own:
            targets.append((item, rule["name"]))
    value.update(game_services=services, allowed_origins=sorted(origins), allowed_tcp=list(tcp.values()))
    cfg = Settings.model_validate(value)
    with DB.begin() as db:
        config = db.scalar(select(Document).where(Document.kind == "config"))
        if config:
            config.body, config.updated = cfg.model_dump(), now()
        else:
            db.add(Document(kind="config", name="settings", body=cfg.model_dump()))
        for item, name in targets:
            key = f"live:{item['host']}:{item['port']}"
            target = db.scalar(select(Document).where(Document.kind == "targets", Document.name == key))
            record = {
                "team": item["host"],
                "host": item["host"],
                "port": item["port"],
                "protocol": item["protocol"],
                "service": name,
                "rank": None,
                "mode": "live",
                "enabled": True,
                "observation": {**item, "source": "network-scan", "checked": now()},
            }
            if target:
                target.body = {
                    **record,
                    **target.body,
                    "service": name,
                    "protocol": item["protocol"],
                    "observation": record["observation"],
                }
            else:
                db.add(Document(kind="targets", name=key, body=record))
    event("network-discovery", f"Registered {len(found)} ports and {len(targets)} targets", actor)
    return {
        key: cfg.model_dump()[key]
        for key in (
            "allowed_cidrs",
            "allowed_origins",
            "allowed_tcp",
            "game_services",
            "official_cidrs",
            "protected_cidrs",
        )
    }


@router.post("/scan")
async def start(body: ScanInput, user=Depends(require("settings"))):
    if body.check_services and not all(allowed(user, p) for p in ("network", "scripts", "flags")):
        raise HTTPException(403, "Для перевірки потрібні права на мережу, скрипти та флаги")
    if settings().emergency:
        raise HTTPException(409, "Спочатку вимкни Emergency Stop")
    if tasks:
        raise HTTPException(409, "Сканування вже триває")
    if body.check_services and body.native_tools:
        from .bridge import bridge

        if any(cap.browser for cap in bridge.capabilities.values()):
            raise HTTPException(409, "Спочатку заверши вхід в окремому браузері")
    requested = expand_scope(body.scope)
    port_scope = json.loads(os.getenv("CENTER_DISCOVERY_PORT_SCOPE", "{}"))
    restricted = [host for host in requested if host in port_scope]
    if restricted:
        if len(requested) != 1:
            raise ValueError("Цей полігон перевіряй окремо за одним IP")
        permitted = parse_ports(",".join(str(port) for port in port_scope[requested[0]]))
        chosen = (
            tuple(port for port in parse_ports(body.ports) if port in permitted)
            if body.ports.strip()
            else permitted
        )
        if not chosen:
            raise ValueError("У цьому діапазоні немає виданих портів сервісів")
        body = body.model_copy(update={"ports": ",".join(map(str, chosen))})
    ports = parse_ports(body.ports)
    excluded, api_ips = await exclusions(body, settings())
    if settings().emergency:
        raise HTTPException(409, "Emergency Stop увімкнено під час підготовки сканування")
    if tasks:
        raise HTTPException(409, "Сканування вже триває")
    hosts = [host for host in requested if not blocked(host, excluded)]
    if not hosts:
        raise ValueError("Усі адреси належать до захищеної інфраструктури")
    inventory = Inventory(hosts, excluded, ports)
    with DB.begin() as db:
        job = Document(
            kind="network-discovery",
            name="IP/CIDR discovery",
            body={
                "status": "Running",
                "scope": body.scope,
                "hosts": len(hosts),
                "port_profile": "custom" if body.ports.strip() else "top1000",
                "port_spec": body.ports.strip(),
                "ports_per_host": len(ports),
                "completed": 0,
                "total": inventory.total,
                "started": now(),
                "excluded_hosts": len(requested) - len(hosts),
                "phase": "quick",
                "excluded": [str(n) for n in excluded],
                "api_ips": sorted(api_ips),
                "results": [],
                "check_services": body.check_services,
                "native_tools": body.native_tools,
            },
        )
        db.add(job)
        db.flush()
        jid = job.id

    async def perform():
        from .runner import runner

        owner = asyncio.current_task()
        runner.external_tasks.add(owner)
        gate.active.add(owner)
        worker = asyncio.create_task(inventory.run())
        status, error, applied = "Succeeded", "", None
        try:
            async with asyncio.timeout(SCAN_SECONDS):
                while not worker.done():
                    await asyncio.wait({worker}, timeout=0.5)
                    cfg = settings()
                    current = [ipaddress.ip_network(c) for c in [*cfg.protected_cidrs, *cfg.official_cidrs]]
                    inventory.denied.update(host for host in hosts if blocked(host, current))
                    with DB.begin() as db:
                        job = db.get(Document, jid)
                        job.body = {
                            **job.body,
                            "phase": inventory.phase,
                            "completed": inventory.completed,
                            "total": inventory.total,
                            "results": list(inventory.open.values()),
                        }
                await worker
            if inventory.capped:
                status = "Partial"
                error = (
                    f"Знайдено {len(inventory.open)} портів — межа одного запуску (128 + паралельні з'єднання). "
                    "Усі знайдені порти збережено; решту перевір вужчим діапазоном."
                )
        except asyncio.CancelledError:
            status = "Cancelled"
        except TimeoutError:
            status = "Partial"
            error = "Досягнуто ліміт 90 секунд. Знайдені порти збережено; решту перевір із меншим scope."
        except Exception as exc:
            while isinstance(exc, BaseExceptionGroup):
                exc = exc.exceptions[0]
            status, error = "Failed", redact(str(exc))[:250]
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)
            try:
                if status in ("Succeeded", "Partial") and not settings().emergency:
                    # A deadline can interrupt banner inspection; finish only the
                    # already observed ports, without resuming the cancelled scan.
                    await inventory.identify_bounded()
                    applied = register(list(inventory.open.values()), inventory.excluded, api_ips, user.name)
                    if body.check_services:
                        from .assessment import ASSESS_SECONDS, assess

                        inventory.phase = "checks"

                        def publish():
                            with DB.begin() as db:
                                job = db.get(Document, jid)
                                job.body = {
                                    **job.body,
                                    "phase": "checks",
                                    "applied": applied,
                                    "results": list(inventory.open.values()),
                                }

                        publish()
                        try:
                            async with asyncio.timeout(3600 if body.native_tools else ASSESS_SECONDS):
                                with DB() as db:
                                    previous = {
                                        (d.body.get("host"), d.body.get("port")): d.body.get("assessment", {})
                                        for d in db.scalars(
                                            select(Document).where(Document.kind == "targets")
                                        )
                                    }
                                queue = sorted(
                                    inventory.open.values(),
                                    key=lambda item: (
                                        previous.get((item["host"], item["port"]), {}).get("status")
                                        == "Complete",
                                        previous.get((item["host"], item["port"]), {}).get("ended", 0),
                                    ),
                                )
                                if body.native_tools:
                                    from .native_scanners import assess_native

                                    native_semaphore = asyncio.Semaphore(3)

                                    async def native(item):
                                        async with native_semaphore:
                                            if settings().emergency:
                                                raise asyncio.CancelledError
                                            await assess_native(item, publish)

                                    async with asyncio.TaskGroup() as native_group:
                                        for item in queue:
                                            native_group.create_task(native(item))
                                    if any(
                                        i.get("assessment", {}).get("status") in ("Partial", "Failed")
                                        for i in queue
                                    ):
                                        status, error = (
                                            "Partial",
                                            "Частина перевірок не завершилась. Відкрий відповіді інструментів.",
                                        )
                                else:
                                    for item in queue:
                                        if settings().emergency:
                                            raise asyncio.CancelledError
                                        await assess(item, jid, publish, collect_flags=True)
                        except TimeoutError:
                            status, error = "Partial", "Час перевірки вийшов. Знайдене збережено."
            except asyncio.CancelledError:
                status, error = "Cancelled", ""
            except Exception as exc:
                status, error = "Failed", redact(str(exc))[:250]
            finally:
                gate.active.discard(owner)
                runner.external_tasks.discard(owner)
                with DB.begin() as db:
                    job = db.get(Document, jid)
                    job.body = {
                        **job.body,
                        "status": status,
                        "phase": "done",
                        "ended": now(),
                        "completed": inventory.completed,
                        "total": inventory.total,
                        "results": list(inventory.open.values()),
                        "applied": applied,
                        "error": error,
                        "unresponsive_hosts": len(set(hosts) - inventory.alive),
                    }
                tasks.pop(jid, None)

    tasks[jid] = asyncio.create_task(perform())
    return {"job_id": jid, "hosts": len(hosts), "ports_per_host": len(ports)}


@router.get("/scans")
def scans(user=Depends(require("read"))):
    with DB() as db:
        return [
            serialize(job)
            for job in db.scalars(
                select(Document)
                .where(Document.kind == "network-discovery")
                .order_by(Document.id.desc())
                .limit(10)
            )
        ]


@router.post("/scans/{jid}/cancel")
async def cancel(jid: int, user=Depends(require("settings"))):
    task = tasks.get(jid)
    if task:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    return {"cancelled": bool(task)}


@router.post("/scans/{jid}/apply")
def apply_found(jid: int, user=Depends(require("settings"))):
    """Apply the ports a finished, non-applying scan (Cancelled/Failed) already found."""
    with DB() as db:
        job = db.get(Document, jid)
    if not job or job.kind != "network-discovery":
        raise HTTPException(404, "Scan not found")
    body = job.body
    if body.get("status") == "Running" or jid in tasks:
        raise HTTPException(409, "Сканування ще триває")
    if body.get("applied"):
        return {"applied": body["applied"], "already": True}
    if not body.get("results"):
        raise ValueError("Сканування не знайшло портів для застосування")
    excluded = [ipaddress.ip_network(n) for n in body.get("excluded", [])]
    applied = register(body["results"], excluded, body.get("api_ips", []), user.name)
    with DB.begin() as db:
        job = db.get(Document, jid)
        job.body = {**job.body, "applied": applied}
    return {"applied": applied, "already": False}
