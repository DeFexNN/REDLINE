import json
from types import SimpleNamespace

import pytest

from center.competition import explicit_verdict, round_layout
from center.config import save_settings, settings
from center.db import now


@pytest.mark.parametrize(
    "value,expected",
    [
        ({"result": {"status": "Accepted", "reason": "ok"}}, "accepted"),
        ({"status": "Rejected"}, "rejected"),
        ("accepted", "accepted"),
        ({"ok": True, "points": 5}, None),
        ({"status": "Accepted", "result": "Rejected"}, None),
        ({"status": "Accepted", "verdict": "Accepted"}, None),
        ({"reason": "Accepted"}, None),
        (["Accepted"], None),
    ],
)
def test_verdict_requires_one_explicit_canonical_answer(value, expected):
    assert explicit_verdict(value) == expected


def round_response():
    current = now()
    return {"round": 3, "server_time": current, "starts_at": current - 1, "ends_at": current + 299}


def test_round_layout_does_not_choose_between_conflicting_objects():
    with pytest.raises(ValueError):
        round_layout({"data": round_response(), "result": round_response()})
    assert round_layout({"data": round_response()})[0] == "data"
    with pytest.raises(ValueError):
        round_layout({"round": 1})


def test_three_field_setup_preserves_game_scope_and_never_posts_a_test_flag(captain, monkeypatch):
    cfg = settings()
    cfg.mode = "live"
    cfg.allowed_cidrs = ["127.0.0.2/32"]
    cfg.protected_cidrs = ["127.0.0.3/32"]
    cfg.flag_pattern = r"LAB\{[A-F0-9]{32}\}"
    save_settings(cfg)
    calls = []

    async def actual(method, url, *args, **kwargs):
        calls.append((method, url, kwargs))
        return SimpleNamespace(status=200, data=json.dumps({"data": round_response()}).encode())

    monkeypatch.setattr("center.competition.gate.details", actual)
    result = captain.post(
        "/api/competition/connect",
        json={
            "round_url": "http://127.0.0.1:8000/round",
            "submit_url": "http://127.0.0.1:8000/submit",
            "token": "X" * 64,
        },
    )
    assert result.status_code == 200, result.text
    assert result.json()["activated"], result.json()
    saved = settings()
    assert saved.allowed_cidrs == cfg.allowed_cidrs
    assert saved.protected_cidrs == cfg.protected_cidrs
    assert saved.endpoints["round"].result_path == "data"
    assert saved.endpoints["submit"].detect_verdict
    assert saved.auto_submit and saved.auto_sync_seconds == 10
    assert calls == [("GET", "http://127.0.0.1:8000/round", {"official": True})]
    assert "X" * 64 not in captain.get("/api/settings").text


def test_unknown_clock_and_missing_flag_format_keep_submission_off(captain, monkeypatch):
    async def unknown(*args, **kwargs):
        return SimpleNamespace(status=200, data=b'{"round": 3}')

    monkeypatch.setattr("center.competition.gate.details", unknown)
    result = captain.post(
        "/api/competition/connect",
        json={
            "round_url": "http://127.0.0.1:8000/round",
            "submit_url": "http://127.0.0.1:8000/submit",
            "token": "X" * 64,
        },
    )
    assert result.status_code == 200
    assert not result.json()["activated"] and not settings().auto_submit
    assert "налаштування" in result.json()["message"]


def test_training_profile_is_not_exposed(captain, monkeypatch, tmp_path):
    monkeypatch.delenv("CENTER_PRACTICE_PROFILE", raising=False)
    assert not captain.get("/api/competition/simple-setup").json()["practice_available"]
    assert captain.post("/api/competition/connect", json={"use_practice": True}).status_code == 404
    profile = tmp_path / "training.json"
    profile.write_text(json.dumps({"token": "Y" * 64, "round_url": "http://127.0.0.1/round"}))
    monkeypatch.setenv("CENTER_PRACTICE_PROFILE", str(profile))
    result = captain.get("/api/competition/simple-setup")
    assert result.json() == {"practice_available": True}
    assert "Y" * 64 not in result.text


@pytest.mark.parametrize(
    "answer,expected", [({"result": {"status": "Accepted"}}, "Accepted"), ({"ok": True}, "Error")]
)
def test_simple_submission_uses_real_verdict_and_stops_on_unknown(captain, monkeypatch, answer, expected):
    from test_competition import active_local_clock

    cfg = active_local_clock(captain)
    cfg.update(
        flag_pattern="TEST-[0-9]+",
        endpoints={
            "submit": {
                "path": "/submit",
                "method": "POST",
                "accepted": ["accepted"],
                "rejected": ["rejected"],
                "detect_verdict": True,
            }
        },
    )
    assert captain.put("/api/settings", json=cfg).status_code == 200
    captain.post("/api/flags", json={"values": ["TEST-1"]})
    calls = []

    async def actual(name, body):
        calls.append((name, body))
        return answer

    monkeypatch.setattr("center.flags.official_request", actual)
    result = captain.post("/api/flags/submit")
    assert result.json()[0]["status"] == expected
    assert calls == [("submit", {"flag": "TEST-1"})]
    assert captain.get("/api/flags").json()[0]["attempts"] == 1
    assert captain.post("/api/flags/submit").json() == []
