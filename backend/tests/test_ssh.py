import asyncio
import threading

import asyncssh
import pytest


@pytest.fixture
def own_ssh(tmp_path):
    root = tmp_path / "machine"
    (root / "srv/app").mkdir(parents=True)
    (root / "srv/app/service.py").write_text("value = 42\n")
    key = asyncssh.generate_private_key("ssh-ed25519")
    client = asyncssh.generate_private_key("ssh-ed25519")

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, candidate):
            return username == "operator" and candidate == client.convert_to_public()

    def process(session):
        session.stdout.write("fixture UTC time\nCPU: 1%\nRAM: 1024\nDisk: 2048\n")
        session.exit(0)

    loop = asyncio.new_event_loop()

    async def start():
        return await asyncssh.create_server(
            Server,
            "127.0.0.1",
            0,
            server_host_keys=[key],
            sftp_factory=lambda channel: asyncssh.SFTPServer(channel, chroot=str(root)),
            process_factory=process,
        )

    server = loop.run_until_complete(start())
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    yield {
        "port": server.get_port(),
        "host_key": key.export_public_key().decode().strip(),
        "client_key": client.export_private_key().decode(),
        "root": root,
    }

    async def stop():
        server.close()
        await server.wait_closed()

    asyncio.run_coroutine_threadsafe(stop(), loop).result(timeout=5)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=5)
    loop.close()


def test_pinned_ssh_diagnostics_and_source(captain, own_ssh):
    fixture = own_ssh
    cfg = captain.get("/api/settings").json()
    cfg.update(
        allowed_cidrs=["127.0.0.1/32"],
        allowed_tcp=[{"host": "127.0.0.1", "port": fixture["port"], "purpose": "ssh"}],
    )
    assert captain.put("/api/settings", json=cfg).status_code == 200
    assert (
        captain.post(
            "/api/ssh-keys", json={"name": "own-key", "private_key": fixture["client_key"]}
        ).status_code
        == 200
    )
    service = captain.post(
        "/api/documents/services",
        json={
            "name": "own-ssh",
            "body": {
                "source_root": "/srv/app",
                "ssh": {
                    "host": "127.0.0.1",
                    "port": fixture["port"],
                    "username": "operator",
                    "key_secret": "own-key",
                    "host_key": fixture["host_key"],
                },
                "integrity_paths": ["service.py"],
            },
        },
    ).json()
    sid = service["id"]
    response = captain.post(f"/api/services/{sid}/source", json={"path": "service.py"})
    assert response.status_code == 200, response.text
    assert response.json()["content"] == "value = 42\n"
    response = captain.post(f"/api/services/{sid}/admin", json={"operation": "telemetry"})
    assert response.status_code == 200, response.text
    assert "CPU" in response.json()["stdout"]
    assert captain.post(f"/api/services/{sid}/integrity").json()[0]["changed"] is False
    (fixture["root"] / "srv/app/service.py").write_text("value = 43\n")
    assert captain.post(f"/api/services/{sid}/integrity").json()[0]["changed"] is True
    # Symlinks may not escape the explicitly configured source directory.
    (fixture["root"] / "srv/secret.py").write_text("outside = True")
    (fixture["root"] / "srv/app/link.py").symlink_to("../secret.py")
    assert captain.post(f"/api/services/{sid}/source", json={"path": "link.py"}).status_code == 400
