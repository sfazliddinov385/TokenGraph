import json
import pytest
from tokengraph.ca_audit import FIXTURES
from tokengraph.policy_coverage import compare, coverage


def test_z3_has_witnesses_then_no_witness_after_fix():
    pytest.importorskip("z3")
    before, after = compare(require_z3=True)
    assert [c["solver"] for c in before["checks"]] == ["sat"] * 5
    assert before["checks"][2]["counterexample"]["group"] == "pilot"
    assert before["checks"][4]["counterexample"]["platform"] in {"linux","macOS"}
    assert all(c["solver"] == "unsat" and c["status"] == "covered" for c in after["checks"])


def test_policy_output_changes_when_fix_is_reverted(tmp_path):
    data = json.loads((FIXTURES/"extended-after.json").read_text())
    data["value"][-1]["state"] = "disabled"
    path = tmp_path/"changed.json"
    path.write_text(json.dumps(data))
    checks = coverage(path)["checks"]
    assert [c["status"] for c in checks] == ["covered"]*4 + ["gap"]
    assert not checks[-1]["counterexample"]["controls"]["bound"]
