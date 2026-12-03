from datetime import timedelta
import json
from pathlib import Path
import subprocess
import sys

import pytest

from tokengraph.exposure import ExposureCapture, analyze


SAMPLE = Path(__file__).resolve().parents[1] / "tokengraph" / "scenario_c.json"


@pytest.fixture
def capture():
    return ExposureCapture.read(SAMPLE)


def test_scenario_c_cli():
    run = subprocess.run([sys.executable, "-m", "tokengraph", "exposure", "--json"], cwd=SAMPLE.parents[1],
                         capture_output=True, text=True, check=True)
    result = json.loads(run.stdout)
    assert result["revocation_event"] == "REVOKE-C"
    windows = {w["token_id"]: w["window_seconds"] for w in result["windows"]}
    assert windows == {"TOKEN-GRAPH-C": 3600, "TOKEN-MAIL-C": 30}
    alert, = result["alerts"]
    assert (alert["event_id"], alert["correlation_id"], alert["seconds_after_revocation"]) == ("REQ-C2", "CORR-C2", 1080)
    assert alert["inside_modeled_window"]


@pytest.mark.parametrize("change", [
    {"token_id": None}, {"token_id": "unknown"}, {"status": 302}, {"status": 403}, {"status": 500},
])
def test_unattributed_and_unsuccessful_requests_are_excluded(capture, change):
    capture.calls = [capture.calls[2].model_copy(update=change)]
    assert analyze(capture)["alerts"] == []


def test_fresh_session_and_new_tokens_are_excluded(capture):
    capture.tokens[0].session = "NEW"
    assert analyze(capture)["alerts"] == []
    capture.tokens[0].session = capture.revocation.session
    capture.tokens[0].issued = capture.revocation.time + timedelta(minutes=1)
    assert analyze(capture)["alerts"] == []


def test_cae_without_matching_ack_uses_expiry_upper_bound(capture):
    capture.enforcement[0].revocation_id = "OTHER"
    mail = next(w for w in analyze(capture)["windows"] if w["audience"] == "Exchange")
    assert (mail["window_seconds"], mail["basis"], mail["enforcement_event"]) == (4800, "token expiry", None)


def test_success_after_enforcement_is_still_evidence(capture):
    capture.calls[1].status = 200
    mail, graph = analyze(capture)["alerts"]
    assert mail["correlation_id"] == "CORR-C1" and not mail["inside_modeled_window"]
    assert graph["inside_modeled_window"]


def test_boundaries_and_offsets(capture):
    call = capture.calls[2]
    call.time = capture.revocation.time
    assert analyze(capture)["alerts"] == []
    call.time = capture.tokens[0].expires
    assert not analyze(capture)["alerts"][0]["inside_modeled_window"]
    raw = json.loads(SAMPLE.read_bytes())
    raw["calls"][2]["time"] = "2026-11-19T05:18:00-06:00"
    assert analyze(ExposureCapture.model_validate(raw))["alerts"][0]["seconds_after_revocation"] == 1080


def test_duplicates_and_reordered_input(capture):
    expected = analyze(capture)
    capture.calls = list(reversed(capture.calls)) + capture.calls
    assert analyze(capture) == expected
    capture.calls.append(capture.calls[0].model_copy(update={"status": 404}))
    with pytest.raises(ValueError, match="Conflicting records"):
        analyze(capture)


def test_correlates_success_to_password_reset_and_revocation_only_with_evidence():
    raw = json.loads(SAMPLE.read_bytes())
    account = raw["revocation"]["account"]
    raw["password_resets"] = [
        {"id": "before-issue", "account": account, "time": "2026-11-19T10:50:00Z"},
        {"id": "other-user", "account": "jo@northwind.example", "time": "2026-11-19T10:58:00Z"},
        {"id": "after-call", "account": account, "time": "2026-11-19T11:19:00Z"},
        {"id": "confirmed-reset", "account": account, "time": "2026-11-19T10:58:00Z"},
    ]
    result = analyze(ExposureCapture.model_validate(raw))
    alert, = result["alerts"]
    assert (alert["event_id"], alert["password_reset_events"]) == ("REQ-C2", ["confirmed-reset"])
    raw["calls"][2]["status"] = 401
    assert analyze(ExposureCapture.model_validate(raw))["alerts"] == []
