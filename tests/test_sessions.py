from datetime import timedelta
import json

import pytest

from tokengraph import FIXTURES
from tokengraph.sessions import IdentityCapture, investigate, session_pairs


@pytest.fixture
def capture():
    return IdentityCapture.read(FIXTURES / "scenario_b.json")


def test_scenario_b_graph_and_vpn_control(capture):
    case, = investigate(capture)
    assert case["signin_ids"] == ["SIGN-B1", "SIGN-B2"]
    assert case["correlation_ids"] == ["CORR-B1", "CORR-B2"]
    assert case["untrusted_device_code_ids"] == ["SIGN-B2"]
    assert {c["resource"] for c in case["changes"]} == {"DEVICE-B", "FACTOR-B", "KEY-B"}
    path, = case["role_paths"]
    assert path[-3:] == [("app_secret", "operations-sync", "KEY-B"), ("app", "operations-sync"),
                         ("role", "Application Administrator")]
    assert "FACTOR-JO" not in json.dumps(case)
    assert {e["evidence"] for e in case["edges"]} == {"SIGN-B1", "SIGN-B2", "AUD-B1", "AUD-B2", "AUD-B3", "SNAP-B"}


@pytest.mark.parametrize("change", [
    {"SessionId": "other"}, {"UserPrincipalName": "different@northwind.example"},
    {"ResultType": "50126"}, {"AutonomousSystemNumber": None}, {"AutonomousSystemNumber": 64512},
    {"SessionId": ""}, {"IPAddress": "192.0.2.15"},
])
def test_signin_pairs_skip_unmatched_observations(capture, change):
    raw = capture.model_dump(mode="json")
    raw["signins"][1].update(change)
    assert not session_pairs(IdentityCapture.model_validate(raw))


def test_window_is_per_pair_and_order_independent(capture):
    a, b = capture.signins[:2]
    b.TimeGenerated = a.TimeGenerated + timedelta(minutes=15)
    older = a.model_copy(update={"Id": "OLD", "TimeGenerated": a.TimeGenerated - timedelta(hours=2)})
    capture.signins = [b, older, a, b]
    assert session_pairs(capture) == [(a.Id, b.Id)]
    b.TimeGenerated += timedelta(microseconds=1)
    assert session_pairs(capture) == []


def test_unrelated_directory_changes_are_excluded(capture):
    capture.changes[0].session = "OTHER"
    capture.changes[1].time += timedelta(days=2)
    case, = investigate(capture)
    assert [c["id"] for c in case["changes"]] == ["AUD-B3"]


def test_changes_between_signins_and_at_last_boundary(capture):
    first, last = capture.signins[:2]
    capture.changes[0].time = first.TimeGenerated + timedelta(minutes=2)
    capture.changes[1].time = last.TimeGenerated + timedelta(hours=24)
    capture.changes[2].time = capture.changes[1].time + timedelta(microseconds=1)
    case, = investigate(capture)
    assert [c["id"] for c in case["changes"]] == ["AUD-B1", "AUD-B2"]
