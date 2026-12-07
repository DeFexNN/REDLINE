import shlex
import shutil
import subprocess

import pytest
import regex
from sqlalchemy import select
from test_runner import create_script, image_available, wait_run

from center.db import DB, Document, Flag
from center.flags import extract
from center.grep_helper import GenerateInput, analyze, generate, infer_format
from center.security import decrypt


def selection(text, value, **extra):
    start = text.index(value)
    return {"text": text, "start": start, "end": start + len(value), **extra}


@pytest.mark.parametrize(
    "value,replacement",
    [
        ("A" * 31 + "=", "Z9" * 15 + "B="),
        ("0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"),
        ("FLAG{abc_DEF123}", "FLAG{xyz_UVW789}"),
        ("LIVE-123", "LIVE-789"),
        ("abcd0123-abcd-4567-8abc-0123456789ab", "1234abcd-0123-abcd-0123-abcdef012345"),
        ("CTF{quote'and+slash/}", "CTF{other'new/value+}"),
    ],
)
def test_context_extracts_rotated_value_not_same_shape_noise(captain, value, replacement):
    text = f"request_id={replacement}\nflag={value}\nstatus=200\n"
    result = generate(GenerateInput(**selection(text, value)))
    assert result["analysis"]["unique"]
    assert [m["value"] for m in result["analysis"]["matches"]] == [value]
    assert regex.fullmatch(result["format_pattern"], replacement)
    rotated = f"request_id={value}\nflag={replacement}\nstatus=200\n"
    assert [m["value"] for m in analyze(result["pattern"], rotated)["matches"]] == [replacement]
    if shutil.which("grep"):
        args = shlex.split(result["grep_command"])
        completed = subprocess.run(args, input=rotated, text=True, capture_output=True, timeout=2)
        assert completed.returncode == 0, completed.stderr
        assert completed.stdout.splitlines() == [replacement]


def test_shell_output_prefers_standalone_line_and_supports_crlf(captain):
    value, noise = "A" * 31 + "=", "B" * 31 + "="
    text = f"🖥️ shell ready\r\nrequest_id={noise}\r\n$ cat flag.txt\r\n{value}\r\n$ "
    response = captain.post("/api/grep-helper/generate", json=selection(text, value))
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    result = response.json()
    assert result["analysis"]["unique"]
    assert result["analysis"]["matches"][0]["value"] == value
    pattern = result["pattern"]
    assert [m["value"] for m in analyze(pattern, text.replace(value, "C" * 31 + "="))["matches"]] == [
        "C" * 31 + "="
    ]


def test_repeated_identical_lines_are_reported_as_ambiguous(captain):
    value = "FLAG{abc123}"
    result = generate(GenerateInput(**selection(f"flag={value}\nflag={value}\n", value)))
    assert result["analysis"]["selected_matched"]
    assert not result["analysis"]["unique"]
    assert result["analysis"]["count"] == 2


def test_variable_length_is_explicit_and_boundaries_reject_partial_tokens(captain):
    pattern = infer_format("CTF{short}", fixed_length=False)
    assert regex.fullmatch(pattern, "CTF{longer_and_new_123}")
    result = generate(GenerateInput(**selection("LIVE-123", "LIVE-123")))
    for text in ("LIVE-1234", "XLIVE-123", "LIVE-123abc"):
        assert not analyze(result["pattern"], text)["matches"]


def test_helper_rejects_bad_spans_redaction_and_regex_and_requires_login(client, captain):
    for body in (
        {"text": "abc", "start": 0, "end": 9},
        {"text": "abc", "start": 1, "end": 1},
        {"text": "я" * 140000, "start": 0, "end": 1},
    ):
        assert captain.post("/api/grep-helper/generate", json=body).status_code == 422
    for value in ("[FLAG → INBOX]", "[REDACTED]", "two words"):
        assert captain.post("/api/grep-helper/generate", json=selection(value, value)).status_code == 400
    for pattern in ("[", "a*", "(?=x)"):
        assert (
            captain.post("/api/grep-helper/test", json={"text": "x", "pattern": pattern}).status_code == 400
        )
    response = captain.post("/api/grep-helper/test", json={"text": "a" * 10000 + "!", "pattern": "(a|aa)+$"})
    assert response.status_code == 400
    assert "50 ms" in response.json()["detail"]
    client.cookies.clear()
    assert client.post("/api/grep-helper/test", json={"text": "x", "pattern": "x"}).status_code == 401


def test_extractor_uses_global_validation_and_does_not_persist_samples(captain):
    cfg = captain.get("/api/settings").json()
    cfg["flag_pattern"] = r"LIVE-[0-9]{3}"
    assert captain.put("/api/settings", json=cfg).status_code == 200
    sample = "request_id=LIVE-999\nflag=LIVE-123\n"
    result = captain.post("/api/grep-helper/generate", json=selection(sample, "LIVE-123")).json()
    assert result["accepted_by_configured_format"]
    with DB() as db:
        assert list(db.scalars(select(Flag))) == []
        assert not any(sample in str(doc.body) for doc in db.scalars(select(Document)))
    extract(sample, "grep-test", 1, pattern=result["pattern"])
    extract(sample, "grep-test", 1, pattern=result["pattern"])
    extract("flag=BAD-123\n", "grep-test", 1, pattern=r"BAD-[0-9]{3}")
    with DB() as db:
        flags = list(db.scalars(select(Flag)))
        assert [decrypt(f.value) for f in flags] == ["LIVE-123"]


def test_bad_saved_extractor_is_rejected(captain):
    response = captain.post(
        "/api/documents/scripts", json={"name": "bad-parser", "body": {"code": "", "flag_extractor": "["}}
    )
    assert response.status_code == 400


def test_original_stdout_is_encrypted_credential_redacted_and_requires_flags(captain):
    from center.config import save_settings, settings
    from center.db import Run
    from center.runner import runner

    cfg = settings()
    cfg.flag_pattern = r"LIVE-[0-9]{3}"
    save_settings(cfg)
    with DB.begin() as db:
        run = Run(document_id=0, status="Succeeded")
        db.add(run)
        db.flush()
        rid = run.id
    runner.record(rid, "output", "flag=LIVE-123\ncredential=private-api-value\n", ["private-api-value"], True)
    runner.record(rid, "output", "finished\n", [], True)
    public = captain.get(f"/api/runs/{rid}").json()["output"]
    assert "LIVE-123" not in public and "private-api-value" not in public
    assert "[FLAG → INBOX]" in public
    response = captain.get(f"/api/grep-helper/runs/{rid}/stdout")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["output"] == "flag=LIVE-123\ncredential=[REDACTED]\nfinished\n"
    with DB() as db:
        captured = db.scalar(select(Document).where(Document.kind == "run-stdout"))
        assert "LIVE-123" not in str(captured.body)
        assert "private-api-value" not in decrypt(captured.body["ciphertext"])
    assert captain.get("/api/documents/run-stdout").status_code == 404
    assert captain.get("/api/grep-helper/runs/999999/stdout").status_code == 404
    captain.post(
        "/api/users", json={"name": "observer", "password": "long-observer-password", "role": "Observer"}
    )
    assert (
        captain.post(
            "/api/login", json={"name": "observer", "password": "long-observer-password"}
        ).status_code
        == 200
    )
    assert captain.get(f"/api/runs/{rid}").status_code == 200
    assert captain.get(f"/api/grep-helper/runs/{rid}/stdout").status_code == 403


@pytest.mark.skipif(not image_available("bash"), reason="Bash worker image not installed")
def test_interactive_cat_output_to_helper_then_rotated_flag_ingest(captain):
    import time

    from center.runner import runner

    cfg = captain.get("/api/settings").json()
    cfg.update(emergency=False, flag_pattern="")
    assert captain.put("/api/settings", json=cfg).status_code == 200
    sid = create_script(
        captain,
        "",
        language="bash",
        files={
            "main.sh": 'printf "ready\\n"\nIFS= read -r command\nif [ "$command" = "cat flag.txt" ]; then cat /work/flag.txt; fi\n',
            "flag.txt": "LIVE-123\n",
        },
        entrypoint="main.sh",
        prepared_target_id=42,
    )

    def cat_run():
        response = captain.post(f"/api/scripts/{sid}/run", json={"timeout": 15})
        assert response.status_code == 200, response.text
        rid = response.json()["id"]
        deadline = time.monotonic() + 10
        while rid not in runner.processes and time.monotonic() < deadline:
            time.sleep(0.05)
        response = captain.post(f"/api/runs/{rid}/input", json={"data": "cat flag.txt\n"})
        assert response.status_code == 200, response.text
        return wait_run(captain, rid)

    first = cat_run()
    assert "LIVE-123" in first["output"]
    helper = captain.post("/api/grep-helper/generate", json=selection(first["output"], "LIVE-123")).json()
    script = captain.get("/api/documents/scripts").json()[0]
    script["body"]["flag_extractor"] = helper["pattern"]
    script["body"]["files"]["flag.txt"] = "LIVE-789\n"
    assert captain.put(f"/api/documents/scripts/{sid}", json=script).status_code == 200
    cfg["flag_pattern"] = helper["format_pattern"]
    assert captain.put("/api/settings", json=cfg).status_code == 200
    second = cat_run()
    assert second["status"] == "Succeeded", second
    assert "[FLAG → INBOX]" in second["output"]
    assert "LIVE-789" not in second["output"]
    with DB() as db:
        assert [decrypt(f.value) for f in db.scalars(select(Flag))] == ["LIVE-789"]
    assert captain.get("/api/documents/scripts").json()[0]["body"]["prepared_target_id"] == 42
