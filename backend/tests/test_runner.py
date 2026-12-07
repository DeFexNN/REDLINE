import subprocess
import time

import pytest

from center.runner import project_files, runner


def image_available(language):
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", f"adcc-worker-{language}:local"], capture_output=True, timeout=5
        )
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def create_script(client, code, language="python", **extra):
    r = client.post(
        "/api/documents/scripts",
        json={"name": "integration", "body": {"code": code, "language": language, **extra}},
    )
    assert r.status_code == 200, r.text
    return r.json()["id"]


def wait_run(client, rid, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        run = next(r for r in client.get("/api/runs").json() if r["id"] == rid)
        if run["status"] not in ("Queued", "Running") and run["ended"]:
            return run
        time.sleep(0.1)
    pytest.fail("Run did not finish within integration budget")


@pytest.mark.parametrize(
    "language,code",
    [
        ("python", 'print("python-ok")'),
        ("bash", 'printf "bash-ok\\n"'),
        ("javascript", 'console.log("javascript-ok")'),
        ("go", 'package main\nimport "fmt"\nfunc main(){fmt.Println("go-ok")}'),
    ],
)
def test_actual_languages(captain, language, code):
    if not image_available(language):
        pytest.skip("Worker image is not installed")
    sid = create_script(captain, code, language)
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 120, "memory_mb": 512, "cpus": 1}).json()[
        "id"
    ]
    run = wait_run(captain, rid, 125)
    assert run["status"] == "Succeeded", run
    assert language + "-ok" in run["output"]


@pytest.mark.skipif(not image_available("python"), reason="Python worker image not installed")
def test_actual_sandbox_properties(captain):
    code = """import os,socket,pathlib,json
assert os.getuid()==65534
try:
    pathlib.Path('/work/escape').write_text('bad')
    raise AssertionError('source writable')
except OSError:
    pass
try:
    pathlib.Path('/etc/escape').write_text('bad')
    raise AssertionError('root writable')
except OSError:
    pass
assert not pathlib.Path('/var/run/docker.sock').exists()
s=socket.socket();s.settimeout(.2)
try:
    s.connect(('1.1.1.1',443))
    raise AssertionError('network reachable')
except OSError:
    pass
print('isolation-ok')
"""
    sid = create_script(captain, code)
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 10}).json()["id"]
    run = wait_run(captain, rid)
    assert run["status"] == "Succeeded", run
    assert "isolation-ok" in run["output"]


@pytest.mark.skipif(not image_available("python"), reason="Python worker image not installed")
def test_timeout_and_stop_cleanup(captain):
    sid = create_script(captain, 'import time\nprint("started",flush=True)\ntime.sleep(30)')
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 1}).json()["id"]
    assert wait_run(captain, rid)["status"] == "TimedOut"
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 30}).json()["id"]
    time.sleep(0.3)
    assert captain.post(f"/api/runs/{rid}/stop").json()["stopped"]
    assert wait_run(captain, rid)["status"] == "Cancelled"
    names = runner.names(rid)
    r = subprocess.run(["docker", "container", "inspect", names[0]], capture_output=True, timeout=5)
    assert r.returncode != 0
    r = subprocess.run(["docker", "volume", "inspect", names[2]], capture_output=True, timeout=5)
    assert r.returncode != 0


@pytest.mark.skipif(not image_available("python"), reason="Python worker image not installed")
def test_output_limit(captain):
    sid = create_script(captain, 'print("x"*300000)')
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 10}).json()["id"]
    run = wait_run(captain, rid)
    assert run["status"] == "Failed"
    assert len(run["output"]) < 262144


@pytest.mark.skipif(not image_available("python"), reason="Python worker image not installed")
def test_project_files_and_secret_redaction(captain):
    captain.post("/api/secrets", json={"name": "test-secret", "value": "keep-me-private-2026"})
    sid = create_script(
        captain,
        "",
        files={
            "main.py": 'import helper,os\nprint(helper.answer)\nprint(os.environ["TOKEN"])',
            "helper.py": "answer=42",
        },
        entrypoint="main.py",
    )
    rid = captain.post(
        f"/api/scripts/{sid}/run", json={"timeout": 10, "secrets": {"TOKEN": "test-secret"}}
    ).json()["id"]
    run = wait_run(captain, rid)
    assert run["status"] == "Succeeded", run
    assert "42" in run["output"]
    assert "[REDACTED]" in run["output"] and "keep-me-private" not in run["output"]


@pytest.mark.parametrize(
    "filename", ["../escape.py", "/tmp/file.py", "a/../../x", "a//b.py", ".git/config", "a/./b.py", "-evil"]
)
def test_project_traversal(filename):
    with pytest.raises(ValueError):
        project_files({"language": "python", "files": {filename: "x"}, "entrypoint": filename})


@pytest.mark.skipif(not image_available("python"), reason="Python worker image not installed")
def test_interactive_input_stays_in_sandbox(captain):
    sid = create_script(captain, 'print("ready",flush=True)\nvalue=input()\nprint("received:"+value)')
    rid = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 15}).json()["id"]
    deadline = time.monotonic() + 10
    while rid not in runner.processes and time.monotonic() < deadline:
        time.sleep(0.05)
    response = captain.post(f"/api/runs/{rid}/input", json={"data": "secret-input-2026\n", "secret": True})
    assert response.status_code == 200, response.text
    result = wait_run(captain, rid)
    assert result["status"] == "Succeeded", result
    assert "received:[REDACTED]" in result["output"]
    assert "secret-input-2026" not in result["output"]
