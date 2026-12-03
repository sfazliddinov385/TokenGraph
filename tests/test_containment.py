import json
import subprocess
import sys

import pytest

from tokengraph import FIXTURES
from tokengraph.containment import run
from tokengraph.response_policy import evaluate
from tokengraph.sessions import IdentityCapture


SAMPLE = FIXTURES / "scenario_b.json"


def test_shared_app_demo_from_cli():
    cmd = [sys.executable, "-m", "tokengraph", "contain", "--json"]
    output = subprocess.run(cmd, capture_output=True, text=True, check=True)
    case, = json.loads(output.stdout)
    assert len(case["before"]["remaining_entry_points"]) == 4
    assert {p[-1] for p in case["session_only"]["remaining_entry_points"]} == {"DEVICE-B", "FACTOR-B", "KEY-B"}
    assert case["after_reviewed_cleanup"] == {"remaining_entry_points": [], "app_users_with_access": {"operations-sync": 120}}
    assert case["broad_actions"] == {"delete_app": "block", "lock_account": "block"}
    assert all(a["decision"] == "review" for a in case["actions"])
    key = next(a for a in case["actions"] if a["type"] == "app_secret")
    assert (key["owner"], key["target"], key["source_event_id"]) == ("operations-sync", "KEY-B", "AUD-B3")


def test_in_use_key_blocks_removal_and_stays_reachable():
    capture = IdentityCapture.read(SAMPLE)
    capture.app_snapshots[0].credential_users = {"KEY-PROD": 119, "KEY-B": 1}
    case, = run(capture)
    assert next(a for a in case["actions"] if a["type"] == "app_secret")["decision"] == "block"
    assert case["after_reviewed_cleanup"]["remaining_entry_points"] == [["app_secret", "operations-sync", "KEY-B"]]
    assert case["after_reviewed_cleanup"]["app_users_with_access"] == {"operations-sync": 120}


def test_legacy_snapshots_report_unknown_impact():
    raw = json.loads(SAMPLE.read_bytes())
    del raw["app_snapshots"][0]["credential_users"]
    del raw["account_tiers"]
    case, = run(IdentityCapture.model_validate(raw))
    assert case["after_reviewed_cleanup"]["app_users_with_access"] == {"operations-sync": None}
    assert next(a for a in case["actions"] if a["type"] == "app_secret")["decision"] == "review"


def test_replay_and_repeated_simulation_preserve_input():
    capture = IdentityCapture.read(SAMPLE)
    capture.changes.extend(capture.changes)
    original = capture.model_dump()
    first, = run(capture)
    second, = run(capture)
    assert capture.model_dump() == original
    assert first == second
    assert len(first["actions"]) == 4


def test_require_opa_fails_explicitly_when_unavailable(monkeypatch):
    monkeypatch.setattr("tokengraph.containment.resolve_opa", lambda: None)
    with pytest.raises(ValueError, match="OPA executable missing"):
        run(IdentityCapture.read(SAMPLE), require_opa=True)


@pytest.mark.parametrize(("overrides", "expected"), [
    ({}, "allow"), ({"evidence": "missing"}, "block"), ({"confidence": "correlated"}, "review"),
    ({"key_usage": "in_use"}, "block"), ({"key_usage": "unknown"}, "review"),
    ({"app_tier": "shared"}, "review"), ({"account_tier": "privileged"}, "review"),
    ({"account_tier": "break_glass"}, "block"), ({"action": "delete_app"}, "block"),
    ({"action": "lock_account"}, "block"),
])
def test_policy_decisions(overrides, expected):
    context = dict(action="remove_app_secret", evidence="matched", confidence="confirmed",
                   account_tier="standard", app_tier="single", key_usage="unused")
    assert evaluate(context | overrides) == expected


def test_verification_applies_only_to_the_confirmed_change():
    capture = IdentityCapture.read(SAMPLE)
    capture.changes[0].confirmation_record = "OWNER-1"
    case, = run(capture)
    assert [(a["type"], a["decision"]) for a in case["actions"]] == [
        ("device", "allow"), ("mfa", "review"), ("app_secret", "review"), ("session", "review")]
    assert case["actions"][0]["confirmation_record"] == "OWNER-1"
    capture.account_tiers[case["account"]] = "break_glass"
    protected, = run(capture)
    assert all(a["decision"] == "block" for a in protected["actions"])


@pytest.mark.parametrize(("count", "owner_verified", "expected"), [
    (2, True, "block"), (0, False, "review"), (None, True, "review"), (0, True, "allow")])
def test_key_observations_and_owner_confirmation(count, owner_verified, expected):
    capture = IdentityCapture.read(SAMPLE)
    app = capture.app_snapshots[0]
    app.active_users = 1
    app.credential_users = None
    app.key_signins = {"KEY-B": count} if count is not None else {}
    app.owner_verified_unused_keys = {"KEY-B"} if owner_verified else set()
    capture.changes[2].confirmation_record = "IR-1"
    case, = run(capture)
    key = next(a for a in case["actions"] if a["type"] == "app_secret")
    assert key["decision"] == expected
