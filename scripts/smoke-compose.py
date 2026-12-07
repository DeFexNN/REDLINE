#!/usr/bin/env python3
"""Actual local health/worker verification; refuses configured competition instances."""

import argparse
import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser()
p.add_argument("--url", default="http://127.0.0.1:8808")
p.add_argument("--project", default="")
p.add_argument("--user", default="")
a = p.parse_args()
if not ipaddress.ip_address(urlsplit(a.url).hostname).is_loopback:
    raise SystemExit("Loopback only")


def bootstrap_file(name):
    return subprocess.check_output(
        [
            "docker",
            "compose",
            *(["-p", a.project] if a.project else []),
            "exec",
            "-T",
            "center",
            "cat",
            f"/data/{name}",
        ],
        cwd=ROOT,
        timeout=5,
        text=True,
    ).strip()


a.user = a.user or bootstrap_file("bootstrap-user")
password = os.getenv("CENTER_ADMIN_PASSWORD") or bootstrap_file("bootstrap-password")
with httpx.Client(base_url=a.url, headers={"X-Center-Request": "1"}, timeout=20, trust_env=False) as client:

    def call(path, method="GET", body=None):
        r = client.request(method, "/api" + path, json=body)
        r.raise_for_status()
        return r.json()

    assert call("/health")["status"] == "ok"
    assert call("/login", "POST", {"name": a.user, "password": password})["role"] == "Captain"
    cfg = call("/settings")
    if cfg["allowed_cidrs"] or cfg["allowed_origins"] or cfg["official_origins"] or cfg["api_verified"]:
        raise SystemExit("Refusing configured competition instance")
    assert not call("/competition/policy")["ai_allowed"]
    assert client.post("/api/simulation/start").status_code == 404
    was_stopped = cfg["emergency"]
    call("/resume", "POST")
    try:
        doc = call(
            "/documents/scripts",
            "POST",
            {
                "name": "Compose isolation self-check",
                "body": {
                    "language": "python",
                    "code": 'import os\nassert os.getuid()==65534\nassert not os.path.exists("/var/run/docker.sock")\nprint("sandbox verified")\n',
                },
            },
        )
        rid = call(f"/scripts/{doc['id']}/run", "POST", {"timeout": 15})["id"]
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            run = call(f"/runs/{rid}")
            if run["ended"]:
                break
            time.sleep(0.2)
        assert run["status"] == "Succeeded", run["error"]
        call("/emergency", "POST")
        assert call("/settings")["emergency"]
        call(f"/documents/scripts/{doc['id']}", "DELETE")
    finally:
        if not was_stopped:
            call("/resume", "POST")
    dashboard = call("/dashboard")
    assert dashboard["mode"] == "live" and dashboard["scoreboard"] is None
    print(
        json.dumps(
            {
                "application": "healthy",
                "worker": "Succeeded",
                "simulation": "removed",
                "ai": "disabled",
                "emergency_restored": was_stopped,
            }
        )
    )
