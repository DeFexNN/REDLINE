"""Executed via stdin only by verify.py in a disposable REDLINE container.

CONFIG is supplied privately over stdin, never as a command argument or a log line.
"""

import http.cookiejar
import json
import os
import re
import time
import urllib.parse
import urllib.request

if os.getenv("CENTER_PRACTICE_VERIFY") != "1":
    raise SystemExit("This check requires the disposable verify.py instance")

CONFIG = globals()["CONFIG"]
PREFIX = CONFIG["prefix"]
PATTERN = r"LAB\{[A-F0-9]{32}\}"
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
)


def api(path, method="GET", body=None):
    request = urllib.request.Request(
        "http://127.0.0.1:8000/api" + path,
        data=json.dumps(body).encode() if body is not None else (b"{}" if method == "POST" else None),
        headers={"Content-Type": "application/json", "X-Center-Request": "1"},
        method=method,
    )
    with opener.open(request, timeout=10) as response:
        return json.load(response)


def official(path, method="GET"):
    request = urllib.request.Request(
        f"http://{PREFIX}.10:8000" + path,
        data=b"{}" if method == "POST" else None,
        headers={
            "Authorization": "Bearer " + CONFIG["token"],
            "Content-Type": "application/json",
        },
        method=method,
    )
    with opener.open(request, timeout=5) as response:
        return json.load(response)


def wait_for(check, message, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.2)
    raise AssertionError(message)


def finished(rid):
    result = wait_for(
        lambda: value if (value := api(f"/runs/{rid}"))["ended"] else None,
        "Worker did not finish",
    )
    assert result["status"] == "Succeeded", "Worker failed: " + result["error"][:250]
    return result


api("/login", "POST", {"name": "captain", "password": CONFIG["center_password"]})
assert not api("/settings")["allowed_cidrs"], "Refusing a configured REDLINE"
scan_id = api("/preparation/network/scan", "POST", {"scope": f"{PREFIX}.0/24"})["job_id"]
discovered = wait_for(
    lambda: next(
        (
            item["body"]
            for item in api("/preparation/network/scans")
            if item["id"] == scan_id and item["body"]["status"] != "Running"
        ),
        None,
    ),
    "IP/CIDR discovery did not finish",
    seconds=100,
)
assert discovered["status"] == "Succeeded", discovered.get("error")
assert discovered["port_profile"] == "top1000" and discovered["ports_per_host"] == 1000
assert discovered["completed"] == discovered["total"] < 5000
network = api("/settings")
assert {s["port"] for s in network["game_services"]} == {8080, 9001}
assert any(
    a["host"] == f"{PREFIX}.20" and a["port"] == 2222 and a["purpose"] == "ssh"
    for a in network["allowed_tcp"]
)
assert {item["body"]["host"] for item in api("/automation/targets")} == {
    f"{PREFIX}.31",
    f"{PREFIX}.32",
}
api("/competition/token", "POST", {"value": CONFIG["token"]})
api(
    "/competition/configure",
    "POST",
    {
        "round_url": f"http://{PREFIX}.10:8000/api/round",
        "submit_url": f"http://{PREFIX}.10:8000/api/submit",
        "game_cidrs": network["allowed_cidrs"],
        "official_cidrs": [f"{PREFIX}.10/32"],
        "protected_cidrs": network["protected_cidrs"],
        "game_origins": network["allowed_origins"],
        "game_services": network["game_services"],
        "game_tcp": network["allowed_tcp"],
        "flag_pattern": PATTERN,
        "round_result_path": "data",
        "submission_result_path": "result.status",
        "accepted": ["Accepted"],
        "rejected": ["Rejected"],
    },
)
wait_for(
    lambda: any(item["team"] == "own" and item["last_ok"] for item in official("/status")["sla"]),
    "Own checker not ready",
)
assert api("/competition/probe-round", "POST")["clock_valid"]
assert api("/competition/activate", "POST")["activated"]
target = next(
    t for t in api("/automation/targets") if t["body"]["port"] == 8080 and t["body"]["host"] == f"{PREFIX}.31"
)
path = "/api/search?" + urllib.parse.urlencode({"q": "' OR 1=1 -- "})
script = api(
    "/operator/http/projects",
    "POST",
    {
        "name": "Practice HTTP check",
        "target_id": target["id"],
        "steps": [{"path": path, "emit": True}],
    },
)
first = finished(api(f"/scripts/{script['id']}/run", "POST", {"network_enabled": True, "timeout": 15})["id"])
assert re.search(PATTERN, api(f"/grep-helper/runs/{first['id']}/stdout")["output"]), (
    "HTTP PoC did not read a current flag"
)
wait_for(
    lambda: api("/dashboard")["flags"].get("Accepted") == 1,
    "HTTP flag was not accepted",
)

project = api("/documents/scripts", "POST", CONFIG["console_project"])
options = {
    "network_enabled": True,
    "timeout": 25,
    "env": {"ADCC_INPUT_JSON": json.dumps({"host": f"{PREFIX}.32", "port": 9001})},
}
rid = api(f"/scripts/{project['id']}/run", "POST", options)["id"]
wait_for(lambda: "cmd> " in api(f"/runs/{rid}")["output"], "Console prompt unavailable")
api(f"/runs/{rid}/input", "POST", {"data": "cat flag.txt\n"})
output = wait_for(
    lambda: (
        value if re.search(PATTERN, (value := api(f"/grep-helper/runs/{rid}/stdout"))["output"]) else None
    ),
    "Console did not print flag",
)["output"]
api(f"/runs/{rid}/input", "POST", {"data": "exit\n"})
finished(rid)
match = re.search(PATTERN, output)
helper = api(
    "/grep-helper/generate",
    "POST",
    {"text": output, "start": match.start(), "end": match.end()},
)
assert helper["analysis"]["unique"], "Generated parser was not unique"
wait_for(
    lambda: api("/dashboard")["flags"].get("Accepted") == 2,
    "Console flag was not accepted",
)
assert all(f["attempts"] == 1 for f in api("/flags")), "Duplicate POST detected"

project["body"].update(
    flag_extractor=helper["pattern"],
    stdin_macro={
        "enabled": True,
        "steps": [
            {"data": "cat flag.txt", "wait_for": "cmd> ", "timeout": 10, "delay_ms": 0},
            {"data": "exit", "wait_for": "cmd> ", "timeout": 10, "delay_ms": 0},
        ],
        "close_after": True,
    },
)
api(
    f"/documents/scripts/{project['id']}",
    "PUT",
    {"name": project["name"], "body": project["body"]},
)
new_round = official("/training/next-round", "POST")["data"]["round"]
wait_for(
    lambda: any(item["team"] == "own" and item["last_ok"] for item in official("/status")["sla"]),
    "Next-round checker not ready",
)
assert api("/competition/probe-round", "POST")["clock_valid"]
rotated = finished(api(f"/scripts/{project['id']}/run", "POST", options)["id"])
rotated_output = api(f"/grep-helper/runs/{rotated['id']}/stdout")["output"]
assert re.search(helper["pattern"], rotated_output), json.dumps(
    {
        "error": "Parser did not survive rotation",
        "pattern": helper["pattern"],
        "output": re.sub(PATTERN, "[FLAG]", rotated_output),
        "stderr": rotated["error"],
    }
)
assert match.group() not in rotated_output, "Flag did not rotate"
wait_for(lambda: api("/dashboard")["flags"].get("Accepted") == 3, "Rotated flag not accepted")

# Real SSH host pinning, SFTP source read, AST recipe and atomic source replacement.
api("/ssh-keys", "POST", {"name": "practice-own", "private_key": CONFIG["own_key"]})
service = api(
    "/documents/services",
    "POST",
    {
        "name": "Own",
        "body": {
            "url": f"http://{PREFIX}.20:8080/health",
            "unit": "notes.service",
            "source_root": "/srv/app",
            "ssh": {
                "host": f"{PREFIX}.20",
                "port": 2222,
                "username": "operator",
                "key_secret": "practice-own",
                "host_key": CONFIG["host_key"],
            },
            "integrity_paths": ["service.py"],
        },
    },
)
source = api(f"/services/{service['id']}/source", "POST", {"path": "service.py"})["content"]
prepared = api(
    "/operator/patch-recipes/preview",
    "POST",
    {"recipe_id": "python-sqlite", "path": "service.py", "source": source},
)
assert prepared["modified"] != source


patch = api(
    "/documents/patches",
    "POST",
    {
        "name": "Practice defense regression",
        "body": {
            "service_id": service["id"],
            "language": "python",
            "path": "service.py",
            "original": source,
            "modified": source,
            "test_code": CONFIG["patch_regression"],
        },
    },
)
pid = patch["id"]
bad_rid = api(f"/patches/{pid}/test", "POST", {"timeout": 15})["run_id"]
bad = wait_for(
    lambda: value if (value := api(f"/runs/{bad_rid}"))["ended"] else None,
    "Vulnerable-source regression did not finish",
)
assert bad["status"] == "Failed" and "Private notes still leak" in bad["error"]
patch["body"]["modified"] = prepared["modified"]
api(f"/documents/patches/{pid}", "PUT", patch)
finished(api(f"/patches/{pid}/test", "POST", {"timeout": 15})["run_id"])
applied = api(f"/patches/{pid}/apply", "POST", {"confirmed": True})
assert applied["status"] == "Applied" and applied["backup_id"]
assert applied["health"]["state"] == "UP"
restart = api(
    f"/services/{service['id']}/admin",
    "POST",
    {"operation": "restart", "confirmed": True},
)
assert restart["exit_code"] == 0 and "validated" in restart["stdout"]
with opener.open(f"http://{PREFIX}.20:8080" + path, timeout=3) as response:
    assert json.load(response)["results"] == []
with opener.open(f"http://{PREFIX}.20:8080/api/search?q=hello", timeout=3) as response:
    assert json.load(response)["results"][0]["body"] == "Welcome to Pocket Notes"
rolled_back = api(f"/patches/{pid}/rollback", "POST", {"confirmed": True})
assert rolled_back["status"] == "RolledBack"
assert rolled_back["health"]["state"] == "UP"
restored = api(f"/services/{service['id']}/source", "POST", {"path": "service.py"})
assert restored["content"] == source
assert api(f"/patches/{pid}/apply", "POST", {"confirmed": True})["status"] == "Applied"
with opener.open(f"http://{PREFIX}.20:8080" + path, timeout=3) as response:
    assert json.load(response)["results"] == []
assert official("/status")["clock"]["round"] == new_round
print(
    json.dumps(
        {
            "manual_setup_contract": "passed",
            "cidr_scan_autofills_services_tcp_and_targets": "passed",
            "default_scan_profile": "top1000 TCP only",
            "isolated_worker_http": "Accepted",
            "stdin_cat_flag": "Accepted",
            "grep_unique_and_rotation": "Accepted",
            "submission_attempts": "once per flag",
            "pinned_ssh_sftp_patch": "passed",
            "patch_regression_rejects_vulnerable_source": "passed",
            "patch_manager_backup_apply_rollback_reapply": "passed",
            "normal_search_after_patch": "passed",
            "user_practice_configuration": "untouched",
        }
    )
)
