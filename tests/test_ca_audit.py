import json
from pathlib import Path
import subprocess
import sys

import pytest

from tokengraph.ca_audit import FIXTURES, Grant, audit_snapshot, finite_check, solver_check


def snapshot(tmp_path, edit):
    data = json.loads((FIXTURES / "after.json").read_bytes())
    edit(data["value"])
    path = tmp_path / "edited.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_cli_compares_original_and_corrected_policies():
    output = subprocess.run([sys.executable, "-m", "tokengraph", "audit-ca", "--json"],
                            cwd=Path(__file__).resolve().parents[1], capture_output=True,
                            text=True, check=True)
    before, after = json.loads(output.stdout)
    assert [row["status"] for row in before["checks"]] == ["gap", "gap"]
    assert [row["status"] for row in after["checks"]] == ["covered", "covered"]
    assert before["checks"][1]["policy_ids"] == []
    assert after["checks"][1]["policy_ids"] == ["CA-REG"]
    assert all(r["profile_counts"]["covered"] == 3 for r in after["checks"])


def test_all_apps_does_not_substitute_for_a_user_action(tmp_path):
    def change(policies):
        policies[1]["conditions"]["applications"] = {"includeApplications": ["All"]}
    report = audit_snapshot(snapshot(tmp_path, change))
    assert [r["status"] for r in report["checks"]] == ["covered", "gap"]


def test_mixed_block_and_grant_are_visible(tmp_path):
    def change(policies):
        block = {**policies[0], "id": "finance-device-block",
                 "conditions": {**policies[0]["conditions"], "platforms": {"includePlatforms": ["windows"]}},
                 "grantControls": {"operator": "AND", "builtInControls": ["block"]}}
        policies.append(block)
    row = audit_snapshot(snapshot(tmp_path, change))["checks"][0]
    assert row["status"] == "partially_blocked"
    assert row["profile_counts"] == {"covered": 2, "gap": 0, "blocked": 1}


@pytest.mark.parametrize("op,expected", [("AND", "covered"), ("OR", "gap")])
def test_device_compliance_and_mfa_are_distinct_requirements(op, expected):
    grant = Grant(operator=op, builtInControls=["mfa", "compliantDevice"])
    assert finite_check([grant], "mfa") == expected


def test_unknown_policy_features_fail_explicitly(tmp_path):
    def change(policies):
        policies[0]["conditions"]["locations"] = {"includeLocations": ["All"]}
    with pytest.raises(ValueError, match="locations"):
        audit_snapshot(snapshot(tmp_path, change))


def test_offline_mode_cannot_report_a_z3_proof(monkeypatch):
    monkeypatch.setitem(sys.modules, "z3", None)
    assert audit_snapshot(FIXTURES / "after.json")["engine"] == "finite model"
    with pytest.raises(ValueError, match="Z3 is unavailable"):
        audit_snapshot(FIXTURES / "after.json", require_z3=True)


def test_z3_and_finite_checks_agree():
    z3 = pytest.importorskip("z3")
    grants = [Grant(operator="AND", builtInControls=["mfa"]),
              Grant(operator="OR", builtInControls=["mfa", "compliantDevice"]),
              Grant(operator="AND", builtInControls=["block"])]
    for combination in ([], grants[:1], grants[1:2], grants[:2], grants):
        for control in ("mfa", "phishing_resistant_mfa", "compliantDevice"):
            assert solver_check(z3, combination, control) == finite_check(combination, control)
    for name in ("before.json", "after.json"):
        assert audit_snapshot(FIXTURES / name, require_z3=True)["engine"] == "finite model + Z3"
