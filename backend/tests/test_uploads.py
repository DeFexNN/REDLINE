import socket
import struct

import pytest
from test_runner import image_available


def pcap_fixture():
    http = b"GET /own-service/check HTTP/1.1\r\nHost: game.local\r\nConnection: close\r\n\r\n"
    ethernet = b"\x00" * 12 + b"\x08\x00"
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40 + len(http),
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton("10.10.0.2"),
        socket.inet_aton("10.10.0.3"),
    )
    tcp = struct.pack("!HHIIBBHHH", 40000, 80, 1, 1, 0x50, 0x18, 8192, 0, 0)
    packet = ethernet + ip + tcp + http
    return (
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack("<IIII", 1796580000, 0, len(packet), len(packet))
        + packet
    )


def test_note_attachments_are_downloads(captain):
    note = captain.post("/api/documents/notes", json={"name": "test", "body": {"content": "# Notes"}}).json()
    url = f"/api/notes/{note['id']}/attachments"
    r = captain.post(url, files={"file": ("checklist.md", b"# Readiness\nKeep SLA high", "text/markdown")})
    assert r.status_code == 200, r.text
    aid = r.json()["id"]
    assert captain.get(url).json()[0]["name"] == "checklist.md"
    r = captain.get("/api/attachments/" + str(aid))
    assert r.content == b"# Readiness\nKeep SLA high"
    assert r.headers["content-type"] == "application/octet-stream"
    assert "attachment;" in r.headers["content-disposition"]
    assert (
        captain.post(
            url, files={"file": ("evil.html", b"<script>alert(1)</script>", "text/html")}
        ).status_code
        == 400
    )
    assert captain.post(url, files={"file": ("fake.png", b"not an image", "image/png")}).status_code == 400


def test_capture_magic_rejected(captain):
    r = captain.post(
        "/api/traffic/import", files={"file": ("bad.pcap", b"invalid", "application/octet-stream")}
    )
    assert r.status_code == 400


@pytest.mark.skipif(not image_available("traffic"), reason="Traffic worker image not installed")
def test_pcap_is_decoded_in_offline_worker(captain):
    r = captain.post(
        "/api/traffic/import",
        files={"file": ("own-service.pcap", pcap_fixture(), "application/octet-stream")},
    )
    assert r.status_code == 200, r.text
    records = r.json()["body"]["records"]
    assert len(records) == 1
    assert records[0]["method"] == "GET"
    assert records[0]["uri"] == "/own-service/check"
    assert records[0]["source"] == "10.10.0.2"
