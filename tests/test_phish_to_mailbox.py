import json
import subprocess
import sys

import pytest

from tokengraph import FIXTURES
from tokengraph.detector import hunt
from tokengraph.events import Capture


SAMPLE = FIXTURES / "scenario_a.json"


def test_demo_includes_only_matched_evidence():
    run = subprocess.run(
        [sys.executable, "-m", "tokengraph", "demo", "--json"],
        check=True, capture_output=True, text=True, cwd=FIXTURES.parents[1],
    )
    finding, = json.loads(run.stdout)
    assert (finding["click_id"], finding["grant_id"], finding["rule_id"]) == (
        "EMAIL-101", "AUDIT-201", "EXCH-304"
    )
    assert finding["forward_to"] == "archive@outside.example"


@pytest.fixture
def chain():
    capture = json.loads(SAMPLE.read_text(encoding="utf-8"))
    capture["events"] = [e for e in capture["events"] if e["event_id"] in {"EMAIL-101", "AUDIT-201", "EXCH-304"}]
    return capture


@pytest.mark.parametrize(("index", "change"), [
    (0, {"verdict": "benign"}),
    (1, {"scopes": ["User.Read"]}),
    (1, {"time": "2026-11-17T10:01:00Z"}),
    (2, {"time": "2026-11-17T10:32:01Z"}),
    (2, {"session_id": "SESSION-OTHER"}),
    (2, {"user": "jo@northwind.example"}),
    (2, {"forward_to": "billing@ops.northwind.example"}),
    (2, {"forward_to": None}),
])
def test_near_misses_do_not_alert(chain, index, change):
    chain["events"][index].update(change)
    assert hunt(Capture.model_validate(chain)) == []


def test_window_boundary_replay_and_event_order(chain):
    click, grant, rule = chain["events"]
    rule["time"] = "2026-11-17T10:32:00Z"
    chain["events"] = [rule, grant, click, rule]
    finding, = hunt(Capture.model_validate(chain))
    assert finding["rule_id"] == "EXCH-304"


def test_same_id_with_different_evidence_is_rejected(chain):
    rule = chain["events"][-1]
    chain["events"].append({**rule, "forward_to": "different@outside.example"})
    with pytest.raises(ValueError, match="Conflicting records"):
        hunt(Capture.model_validate(chain))


def test_nearest_matching_evidence_is_reported(chain):
    click, grant, _ = chain["events"]
    chain["events"].extend([
        {**click, "event_id": "EMAIL-NEAR", "time": "2026-11-17T10:03:00Z"},
        {**grant, "event_id": "AUDIT-NEAR", "time": "2026-11-17T10:07:00Z"},
    ])
    finding, = hunt(Capture.model_validate(chain))
    assert (finding["click_id"], finding["grant_id"]) == ("EMAIL-NEAR", "AUDIT-NEAR")


def test_report_times_share_one_time_zone(chain):
    chain["events"][0]["time"] = "2026-11-17T04:02:00-06:00"
    finding, = hunt(Capture.model_validate(chain))
    assert finding["click_time"] == "2026-11-17T10:02:00.000000Z"


def test_mailbox_settings_permission_alone_is_enough(chain):
    # Microsoft Graph creates inbox rules with MailboxSettings.ReadWrite, not Mail.ReadWrite.
    chain["events"][1]["scopes"] = ["MailboxSettings.ReadWrite", "offline_access"]
    finding, = hunt(Capture.model_validate(chain))
    assert finding["rule_id"] == "EXCH-304"
