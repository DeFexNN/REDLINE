import asyncio
import errno
import socket
import socketserver
import threading

import pytest
from test_fleet import game_server as game_server
from test_fleet import wait_until

from center import discovery
from center.config import GameService, save_settings, settings
from center.network import ScopeError, gate
from center.port_profiles import TOP_TCP_PORTS


def scan(client, scope, **kwargs):
    result = client.post("/api/preparation/network/scan", json={"scope": scope, **kwargs})
    assert result.status_code == 200, result.text
    jid = result.json()["job_id"]
    return wait_until(
        client,
        lambda: next(
            (
                job["body"]
                for job in client.get("/api/preparation/network/scans").json()
                if job["id"] == jid and job["body"]["status"] != "Running"
            ),
            None,
        ),
    )


@pytest.fixture
def banner_servers():
    servers, threads = [], []
    for banner in (b"SSH-2.0-training-1.2\r\n", b"Training console\n$ "):

        class Handler(socketserver.BaseRequestHandler):
            def handle(self, banner=banner):
                try:
                    self.request.sendall(banner)
                except OSError:
                    pass

        server = socketserver.ThreadingTCPServer(("127.0.0.2", 0), Handler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers.append(server)
        threads.append(thread)
    yield [server.server_address[1] for server in servers]
    for server, thread in zip(servers, threads):
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.fixture
def small_scan(monkeypatch, game_server, banner_servers):
    with socket.socket() as sock:
        sock.bind(("127.0.0.2", 0))
        closed = sock.getsockname()[1]
    monkeypatch.setattr(discovery, "TOP_TCP_PORTS", (closed, game_server.server_port, *banner_servers))
    return game_server.server_port, *banner_servers


def test_ip_bootstrap_discovers_nonstandard_ports_and_registers_without_api(captain, small_scan):
    http, ssh, tcp = small_scan
    assert not settings().api_verified
    result = scan(captain, "127.0.0.2")
    assert result["status"] == "Succeeded", result
    assert result["completed"] == result["total"] == 4
    by_port = {item["port"]: item for item in result["results"]}
    assert by_port[http]["protocol"] == "http"
    assert by_port[ssh]["purpose"] == "ssh"
    assert by_port[tcp]["protocol"] == "tcp"
    cfg = settings()
    assert not cfg.api_verified and not cfg.auto_submit and not cfg.endpoints
    assert {(s.protocol, s.port) for s in cfg.game_services} == {("http", http), ("tcp", tcp)}
    assert {(a.host, a.port, a.purpose) for a in cfg.allowed_tcp} == {
        ("127.0.0.2", ssh, "ssh"),
        ("127.0.0.2", tcp, "automation"),
    }
    targets = captain.get("/api/automation/targets").json()
    assert {t["body"]["port"] for t in targets} == {http, tcp}
    assert all(t["body"]["observation"]["source"] == "network-scan" for t in targets)
    assert scan(captain, "127.0.0.2")["status"] == "Succeeded"
    assert len(settings().game_services) == len(captain.get("/api/automation/targets").json()) == 2


def test_subnet_skips_organizer_and_preserves_explicit_service_names(captain, small_scan, monkeypatch):
    http, _, _ = small_scan
    cfg = settings()
    cfg.game_services = [GameService(name="notes", protocol="http", port=http)]
    save_settings(cfg)
    requested = []
    original = gate.discovery_connection

    async def record(host, *args, **kwargs):
        requested.append(host)
        return await original(host, *args, **kwargs)

    monkeypatch.setattr(gate, "discovery_connection", record)
    result = scan(captain, "127.0.0.0/30", official_urls=["http://127.0.0.1:12345/api/round"])
    assert result["status"] == "Succeeded" and result["excluded_hosts"] == 1
    assert set(requested) == {"127.0.0.2"}
    assert "127.0.0.1/32" in settings().official_cidrs
    assert next(s for s in settings().game_services if s.port == http).name == "notes"


@pytest.mark.parametrize(
    "scope", ["127.0.0.0/16", "localhost", "224.0.0.1", "169.254.1.1", "::", "255.255.255.255"]
)
def test_invalid_scope_rejected_before_connect(captain, monkeypatch, scope):
    async def forbidden(*args, **kwargs):
        pytest.fail("Invalid discovery request reached the network")

    monkeypatch.setattr(gate, "discovery_connection", forbidden)
    assert captain.post("/api/preparation/network/scan", json={"scope": scope}).status_code == 400


@pytest.mark.parametrize("during_identification", [False, True])
def test_cancel_and_emergency_stop_do_not_register_results(captain, monkeypatch, during_identification):
    entered = threading.Event()

    async def slow(self):
        if during_identification:
            return
        entered.set()
        await asyncio.sleep(60)

    monkeypatch.setattr(discovery.Inventory, "run", slow)
    if during_identification:

        async def identify(self):
            entered.set()
            await asyncio.sleep(60)

        monkeypatch.setattr(discovery.Inventory, "identify", identify)
    for emergency in (False, True):
        entered.clear()
        result = captain.post("/api/preparation/network/scan", json={"scope": "127.0.0.2"})
        assert result.status_code == 200, result.text
        jid = result.json()["job_id"]
        assert entered.wait(timeout=2)
        assert captain.post("/api/preparation/network/scan", json={"scope": "127.0.0.3"}).status_code == 409
        path = "/api/emergency" if emergency else f"/api/preparation/network/scans/{jid}/cancel"
        assert captain.post(path).status_code == 200
        job = captain.get("/api/preparation/network/scans").json()[0]["body"]
        assert job["status"] == "Cancelled" and job["applied"] is None
        assert not settings().allowed_cidrs and not settings().game_services
        assert captain.get("/api/automation/targets").json() == []
    assert captain.post("/api/preparation/network/scan", json={"scope": "127.0.0.2"}).status_code == 409


def test_deadline_retains_found_ports_and_reports_incomplete_coverage(captain, monkeypatch):
    monkeypatch.setattr(discovery, "SCAN_SECONDS", 0.05)

    async def slow(self):
        self.open[("127.0.0.2", 8080)] = {
            "host": "127.0.0.2",
            "port": 8080,
            "protocol": "http",
            "purpose": "automation",
            "banner": "fixture",
        }
        self.completed, self.total = 1, 1000
        await asyncio.sleep(60)

    monkeypatch.setattr(discovery.Inventory, "run", slow)
    result = scan(captain, "127.0.0.2")
    assert result["status"] == "Partial" and result["error"]
    assert result["completed"] < result["total"]
    assert len(settings().game_services) == 1 and result["applied"]


@pytest.mark.asyncio
async def test_port_cap_keeps_found_ports_instead_of_failing(monkeypatch):
    monkeypatch.setattr(discovery, "MAX_OPEN_PORTS", 3)

    async def refused(host, port, *args, **kwargs):
        if port in (22, 80, 443, 8080, 8000):
            return None, None
        raise ConnectionRefusedError(errno.ECONNREFUSED, "fixture")

    monkeypatch.setattr(gate, "discovery_connection", refused)

    async def no_banner(self):
        pass

    monkeypatch.setattr(discovery.Inventory, "identify", no_banner)
    inventory = discovery.Inventory(["127.0.0.2"], [])
    await inventory.run()
    assert inventory.capped and len(inventory.open) >= 3
    assert inventory.total == inventory.completed


def test_cap_message_reports_actual_count(captain, monkeypatch):
    monkeypatch.setattr(discovery, "MAX_OPEN_PORTS", 2)

    async def many(self):
        self.open = {
            (f"127.0.0.{i}", 80): {
                "host": f"127.0.0.{i}",
                "port": 80,
                "protocol": "tcp",
                "purpose": "automation",
                "banner": "x",
            }
            for i in range(1, 5)
        }
        self.capped = True

    monkeypatch.setattr(discovery.Inventory, "run", many)
    result = scan(captain, "127.0.0.2")
    assert result["status"] == "Partial"
    assert "Знайдено 4 портів" in result["error"]
    assert len(result["results"]) == 4


@pytest.mark.asyncio
async def test_slow_banner_does_not_discard_found_ports(monkeypatch):
    async def refused(host, port, *args, **kwargs):
        if port in (22, 80, 443):
            return None, None
        raise ConnectionRefusedError(errno.ECONNREFUSED, "fixture")

    async def hang(host, port, permit):
        await asyncio.sleep(60)

    monkeypatch.setattr(gate, "discovery_connection", refused)
    monkeypatch.setattr(discovery, "fingerprint", hang)
    inventory = discovery.Inventory(["127.0.0.2"], [], ports=(22, 80, 443, 8080))
    await asyncio.wait_for(inventory.run(), timeout=discovery.IDENTIFY_SECONDS + 10)
    assert inventory.phase == "identify"
    assert {port for _, port in inventory.open} == {22, 80, 443}


def test_known_own_machine_gets_network_rules_without_attack_targets(captain, small_scan, monkeypatch):
    monkeypatch.setenv("CENTER_DISCOVERY_OWN_HOSTS", "127.0.0.2")
    assert scan(captain, "127.0.0.2")["status"] == "Succeeded"
    assert settings().allowed_tcp and settings().allowed_origins
    assert captain.get("/api/automation/targets").json() == []


@pytest.mark.asyncio
async def test_default_three_hosts_stop_after_3000_probes(monkeypatch):
    assert len(TOP_TCP_PORTS) == len(set(TOP_TCP_PORTS)) == 1000
    assert {22, 80, 443, 2222, 8080, 9001} <= set(TOP_TCP_PORTS)
    calls = []

    async def refused(host, port, *args, **kwargs):
        calls.append((host, port))
        raise ConnectionRefusedError(errno.ECONNREFUSED, "fixture")

    monkeypatch.setattr(gate, "discovery_connection", refused)
    inventory = discovery.Inventory(["127.0.0.2", "127.0.0.3", "127.0.0.4"], [])
    await inventory.run()
    assert len(calls) == len(set(calls)) == inventory.completed == inventory.total == 3000
    assert all(port in TOP_TCP_PORTS for host, port in calls)
    assert not inventory.open


def test_custom_ports_do_not_probe_other_open_services(captain, small_scan, monkeypatch):
    http, ssh, tcp = small_scan
    called = []
    original = gate.discovery_connection

    async def record(host, port, *args, **kwargs):
        called.append(port)
        return await original(host, port, *args, **kwargs)

    monkeypatch.setattr(gate, "discovery_connection", record)
    result = scan(captain, "127.0.0.2", ports=f"{http},{tcp}-{tcp},{http}")
    assert result["status"] == "Succeeded", result
    assert result["port_profile"] == "custom"
    assert result["ports_per_host"] == result["completed"] == result["total"] == 2
    assert {item["port"] for item in result["results"]} == {http, tcp}
    assert set(called) == {http, tcp} and ssh not in called
    assert not any(item.purpose == "ssh" for item in settings().allowed_tcp)


@pytest.mark.parametrize("ports", ["0", "65536", "9000-8000", "80-", "http", "1-65536", "22/tcp", "-1"])
def test_invalid_ports_rejected_before_network(captain, monkeypatch, ports):
    async def forbidden(*args, **kwargs):
        pytest.fail("Invalid port input reached network preparation")

    monkeypatch.setattr(discovery, "exclusions", forbidden)
    assert (
        captain.post("/api/preparation/network/scan", json={"scope": "127.0.0.2", "ports": ports}).status_code
        == 400
    )
    assert captain.get("/api/preparation/network/scans").json() == []


def test_manual_range_is_deduplicated_and_full_range_requires_explicit_input():
    assert discovery.parse_ports("22,80,8000-8002,80") == (22, 80, 8000, 8001, 8002)
    assert len(discovery.parse_ports("")) == 1000
    assert len(discovery.parse_ports(" ")) == 1000
    explicit = discovery.parse_ports("1-65535")
    assert len(explicit) == 65535 and (explicit[0], explicit[-1]) == (1, 65535)


def test_observer_cannot_grant_network_scope(captain):
    captain.post(
        "/api/users", json={"name": "observer", "password": "long-observer-password", "role": "Observer"}
    )
    assert (
        captain.post(
            "/api/login", json={"name": "observer", "password": "long-observer-password"}
        ).status_code
        == 200
    )
    assert captain.post("/api/preparation/network/scan", json={"scope": "127.0.0.2"}).status_code == 403


@pytest.mark.asyncio
async def test_discovery_capability_cannot_connect_outside_requested_hosts():
    permit = discovery.Inventory(["127.0.0.2"], [], [80])
    with pytest.raises(ScopeError):
        await gate.discovery_connection("127.0.0.3", 80, permit, 0.1)
    with pytest.raises(ScopeError):
        await gate.discovery_connection("127.0.0.2", 443, permit, 0.1)
    permit.denied.add("127.0.0.2")
    with pytest.raises(ScopeError):
        await gate.discovery_connection("127.0.0.2", 80, permit, 0.1)


@pytest.mark.asyncio
@pytest.mark.parametrize("secure", [False, True])
async def test_fingerprint_fragmented_http_and_self_signed_https(tmp_path, secure):
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    context = None
    if secure:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        current = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(current - datetime.timedelta(days=1))
            .not_valid_after(current + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)

    async def serve(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HT")
            await writer.drain()
            await asyncio.sleep(0.02)
            writer.write(b"TP/1.0 200 OK\r\nServer: fixture/1.2\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            await discovery.close(writer)

    server = await asyncio.start_server(serve, "127.0.0.2", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    try:
        result = await discovery.fingerprint(
            "127.0.0.2", port, discovery.Inventory(["127.0.0.2"], [], [port])
        )
        assert result["protocol"] == ("https" if secure else "http"), result
        assert result["product"] == "fixture" and result["version"] == "1.2"
    finally:
        server.close()
        await server.wait_closed()


def test_fixed_demo_ports_never_expand_to_organizer_ports(captain, monkeypatch):
    import json

    from center import discovery

    monkeypatch.setenv("CENTER_DISCOVERY_PORT_SCOPE", json.dumps({"192.168.0.178": [10001, 10002]}))
    called = []

    async def capture(body, cfg):
        called.append(body.ports)
        raise ValueError("Stopped before network")

    monkeypatch.setattr(discovery, "exclusions", capture)
    result = captain.post("/api/preparation/network/scan", json={"scope": "192.168.0.178"})
    assert result.status_code >= 400 and called == ["10001,10002"]
    called.clear()
    result = captain.post(
        "/api/preparation/network/scan", json={"scope": "192.168.0.178", "ports": "8000,9000"}
    )
    assert result.status_code >= 400 and not called


def test_fixed_demo_trims_wide_range_before_any_network_access(captain, monkeypatch):
    import json

    from center import discovery

    monkeypatch.setenv("CENTER_DISCOVERY_PORT_SCOPE", json.dumps({"192.168.0.178": [10001, 10002, 11001]}))
    called = []

    async def capture(body, cfg):
        called.append(body.ports)
        raise ValueError("Stopped before network")

    monkeypatch.setattr(discovery, "exclusions", capture)
    result = captain.post(
        "/api/preparation/network/scan", json={"scope": "192.168.0.178", "ports": "10000-11000"}
    )
    assert result.status_code >= 400 and called == ["10001,10002"]


def test_unreachable_container_is_reported_as_a_network_problem(monkeypatch):
    import asyncio
    import errno

    from center import discovery

    async def unreachable(*args, **kwargs):
        raise OSError(errno.ENETUNREACH, "Network unreachable")

    monkeypatch.setattr(discovery.gate, "discovery_connection", unreachable)
    with pytest.raises(ValueError, match="мережевого доступу"):
        asyncio.run(discovery.Inventory(["192.168.0.178"], [], [10001]).probe("192.168.0.178", 10001))
