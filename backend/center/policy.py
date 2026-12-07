"""Deployment policy is outside mutable UI configuration."""

import os


def competition_mode():
    return os.getenv("CENTER_COMPETITION_MODE", "1") != "0"


def ai_allowed():
    return not competition_mode()


def public_policy():
    return {
        "competition_mode": competition_mode(),
        "ai_allowed": ai_allowed(),
        "patches_require_manual_approval": True,
        "organizer_infrastructure_protected": True,
        "flags_valid_for_rounds": 1,
        "rules_source": "Operator-provided Ukraine CTF 2026 announcement; URLs withheld until start",
    }
