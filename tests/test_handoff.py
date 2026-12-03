import json
import shutil
import subprocess

import pytest

from tokengraph import FIXTURES
from tokengraph.detector import hunt
from tokengraph.events import Capture
from tokengraph.handoff import PLAN, evidence, export_cases
from tokengraph.kql_sample import QUERY, scenario_query


SAMPLE = FIXTURES / "scenario_a.json"


def test_incident_packet_has_verified_evidence_and_is_repeatable(tmp_path):
    capture = Capture.read(SAMPLE)
    folder, = export_cases(capture, tmp_path)
    assert export_cases(capture, tmp_path) == [folder]
    ticket = json.loads((folder / "servicenow.json").read_bytes())
    report = (folder / "incident-report.md").read_text(encoding="utf-8")
    assert list(ticket) == ["short_description", "description"]
    for text in [report, ticket["description"]]:
        assert all(ref in text for ref in ["EMAIL-101", "AUDIT-201", "EXCH-304", "SESSION-A"])
        assert "EXCH-303" not in text
        assert "Open for investigation" in text
    actions = json.loads((folder / "proposed-actions.json").read_bytes())
    assert [a["evidence_id"] for a in actions] == ["AUDIT-201", "AUDIT-201", "EXCH-304"]
    assert [a["target"] for a in actions] == ["alex@northwind.example", "invoice-reader", "archive@outside.example"]
    assert (folder / "review-plan.ps1").read_bytes() == PLAN.read_text(encoding="utf-8").encode()
    (folder / "servicenow.json").write_text("analyst edits", encoding="utf-8")
    with pytest.raises(ValueError, match="Existing case files changed"):
        export_cases(capture, tmp_path)
    assert (folder / "servicenow.json").read_text() == "analyst edits"


def test_no_case_for_empty_capture(tmp_path):
    assert export_cases(Capture(internal_domains=["northwind.example"], events=[]), tmp_path) == []
    assert list(tmp_path.iterdir()) == []


def test_evidence_disagreement_is_rejected():
    capture = Capture.read(SAMPLE)
    case, = hunt(capture)
    events = {e.event_id: e for e in capture.events}
    for key, value in [("rule_time", "10:10"), ("grant_id", "AUDIT-202"), ("forward_to", "wrong@partner.example")]:
        with pytest.raises(ValueError):
            evidence({**case, key: value}, events)


def test_powershell_plan_uses_only_read_and_display_cmdlets():
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell:
        pytest.skip("PowerShell syntax check requires PowerShell")
    inspect = """
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        (Resolve-Path 'tokengraph/review-plan.ps1'), [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
        ForEach-Object { $_.GetCommandName() }
    """
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", inspect],
                            cwd=PLAN.parents[1], capture_output=True, text=True, check=True)
    assert set(result.stdout.split()) == {"Get-Content", "Join-Path", "ConvertFrom-Json", "ForEach-Object", "Select-Object"}


def test_kql_sample_contains_the_same_query_and_source_events():
    sample = scenario_query()
    query = QUERY.read_text(encoding="utf-8")
    assert sample[sample.index("let events ="):] == query[query.index("let events ="):]
    for event in Capture.read(SAMPLE).events:
        assert sample.count(json.dumps(event.event_id)) == 1
    assert "let as_of = now();" not in sample
