from datetime import timedelta
from html.parser import HTMLParser
import json
import subprocess
import sys

import pytest

from tokengraph import FIXTURES
from tokengraph.exposure import ExposureCapture, analyze
from tokengraph.hybrid import HybridCapture, correlate
from tokengraph.lineage import DelegationCapture, trace
from tokengraph.showcase import ROOT


def test_all_four_scenarios_through_cli_and_report(tmp_path):
    report = tmp_path / "report.html"
    cmd = [sys.executable, "-m", "tokengraph", "demo", "--all", "--json", "--html", str(report)]
    run = subprocess.run(cmd, cwd=ROOT.parent, capture_output=True, text=True, check=True)
    cases = json.loads(run.stdout)
    assert list(cases) == ["A", "B", "C", "D"]
    assert cases["A"]["mailbox_findings"][0]["rule_id"] == "EXCH-304"
    assert cases["B"]["simulations"][0]["after_reviewed_cleanup"]["app_users_with_access"] == {"operations-sync": 120}
    c = cases["C"]["delegation"]
    chain, = c["chains"]
    assert [n[0] for n in chain["nodes"]] == ["account", "session", "agent", "MCP", "token", "API"]
    assert chain["edge_evidence"] == ["DELEGATE-C", "DELEGATE-C", "MCP-C1", "ISSUE-C1", "ISSUE-C1"]
    assert chain["scopes_outside_baseline"] == ["Sites.Read.All"]
    assert chain["observed_post_revocation_event_ids"] == ["REQ-C2"]
    assert c["audience_mismatches"][0]["status"] == 403
    assert cases["D"]["hybrid_findings"][0]["cloud_event"] == "CLOUD-D1"
    html = report.read_text(encoding="utf-8")
    HTMLParser().feed(html)
    assert html.count("<section>") == html.count("<details>") == 4
    assert all(ref in html for ref in ("EXCH-304", "AUD-B3", "REQ-C2", "CLOUD-D1"))
    report.write_text("analyst edits", encoding="utf-8")
    assert subprocess.run(cmd, cwd=ROOT.parent, capture_output=True).returncode != 0
    assert report.read_text() == "analyst edits"


@pytest.fixture
def agent_data():
    return ExposureCapture.read(FIXTURES / "scenario_c.json"), DelegationCapture.read(FIXTURES / "delegation_c.json")


@pytest.mark.parametrize("change", ["wrong_account", "failed_request", "early_issuance", "unrelated_event"])
def test_agent_evidence_is_scoped_to_observed_chain(agent_data, change):
    capture, grants = agent_data
    if change == "wrong_account":
        grants.grants[0].account = "jo@northwind.example"
    elif change == "failed_request":
        grants.requests[0].status = 403
    elif change == "early_issuance":
        capture.tokens[0].issued = grants.requests[0].time - timedelta(seconds=1)
    else:
        grants.issues[0].id = "UNRELATED"
    assert trace(capture, grants, analyze(capture))["chains"] == []


def test_unknown_baseline_and_denied_api_access(agent_data):
    capture, grants = agent_data
    grants.baselines = []
    capture.calls[2].status = 403
    chain, = trace(capture, grants, analyze(capture))["chains"]
    assert chain["scopes_outside_baseline"] is None
    assert chain["modeled_seconds_after_revocation"] == 3600 and chain["observed_post_revocation_event_ids"] == []


@pytest.mark.parametrize("change", [
    {"account":"jo@northwind.example"}, {"device":"unrelated"}, {"os_family":"windows"},
    {"token_type":"other"}, {"result":"failure"}, {"ip":"203.0.113.10"}, {"os_family":"unknown"},
])
def test_hybrid_near_misses(change):
    raw = json.loads((FIXTURES / "scenario_d.json").read_bytes())
    raw["cloud"][0].update(change)
    assert not correlate(HybridCapture.model_validate(raw))


def test_hybrid_device_ids_match_without_regard_to_letter_case():
    # The KQL versions lowercase both device IDs. The local detector must link the same records.
    raw = json.loads((FIXTURES / "scenario_d.json").read_bytes())
    raw["endpoint"][0]["device"] = "dev-fin-04"
    finding, = correlate(HybridCapture.model_validate(raw))
    assert (finding["endpoint_event"], finding["cloud_event"]) == ("WAM-D1", "CLOUD-D1")
    raw["endpoint"][0]["device"] = "dev-fin-05"
    assert not correlate(HybridCapture.model_validate(raw))


def test_hybrid_window_and_deduplication():
    d = HybridCapture.read(FIXTURES / "scenario_d.json")
    d.cloud[0].time = d.endpoint[0].time + timedelta(minutes=10)
    d.cloud.append(d.cloud[0])
    finding, = correlate(d)
    assert (finding["endpoint_event"], finding["cloud_event"], finding["correlation_id"]) == ("WAM-D1", "CLOUD-D1", "CORR-D1")
    d.cloud[0].time += timedelta(seconds=1)
    assert not correlate(d)
