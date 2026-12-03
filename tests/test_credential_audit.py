import json
from pathlib import Path
import subprocess
import sys

import pytest

from tokengraph.credential_audit import verify_cleanup


EVIDENCE = Path(__file__).resolve().parents[1] / "docs" / "evidence" / "entra-audit"
APP = "621dfaf9-a32d-44ca-9ea0-18ce9b6d3d78"
REMOVED = "a6899ecf-a7ac-4eba-86ba-e9372da1d141"
RETAINED = "8f6027ac-d9fb-4bcd-b947-6fecb8a4c8a4"
OTHER = "3706d612-282b-4a0b-b337-c27322f173f9"


def record(kind="removal"):
    return json.loads((EVIDENCE / f"{kind}.json").read_bytes())


@pytest.mark.parametrize("kind,code,before,after", [("removal", 0, 4, 3), ("addition", 1, 3, 4)])
def test_public_audit_records_through_cli(kind, code, before, after):
    args = [sys.executable, "-m", "tokengraph", "verify-cleanup", str(EVIDENCE / f"{kind}.json"),
            "--app", APP, "--removed", REMOVED, "--retained", RETAINED, "--json"]
    run = subprocess.run(args, text=True, capture_output=True)
    assert run.returncode == code, run.stderr
    result = json.loads(run.stdout)
    assert result["verified"] == (code == 0)
    assert (result["before_count"], result["after_count"]) == (before, after)
    assert result["retained_key_present_in_both"]
    assert result["removed" if code == 0 else "added"] == [{"id": REMOVED, "name": "REMOVE-2"}]


def test_select_one_event_from_a_graph_page():
    removed = dict(record(), id="removal-event")
    page = {"value": [dict(record("addition"), id="addition-event"), removed]}
    with pytest.raises(ValueError, match="2 matching"):
        verify_cleanup(page, APP, REMOVED, RETAINED)
    assert verify_cleanup(page, APP.upper(), REMOVED, RETAINED, "removal-event")["verified"]
    with pytest.raises(ValueError, match="0 matching"):
        verify_cleanup(page, APP, REMOVED, RETAINED, "absent")


@pytest.mark.parametrize("kind", ["failed", "other-app", "service-principal", "null-inventory", "truncated", "duplicate"])
def test_missing_or_ambiguous_evidence(kind):
    event = record()
    target = event["targetResources"][0]
    prop = target["modifiedProperties"][0]
    if kind == "failed":
        event["result"] = "failure"
    elif kind == "other-app":
        target["id"] = OTHER
    elif kind == "service-principal":
        target["type"] = "ServicePrincipal"
    elif kind == "null-inventory":
        prop["newValue"] = None
    elif kind == "truncated":
        prop["oldValue"] = '["..."]'
    else:
        prop["oldValue"] = json.loads(prop["oldValue"]) * 2
    with pytest.raises(ValueError):
        verify_cleanup(event, APP, REMOVED, RETAINED)


@pytest.mark.parametrize("change", ["extra-removal", "new-key", "same-name-replacement", "reordered-only"])
def test_only_the_requested_key_id_may_disappear(change):
    event = record()
    prop = event["targetResources"][0]["modifiedProperties"][0]
    after = json.loads(prop["newValue"])
    if change == "extra-removal":
        after = [entry for entry in after if OTHER not in entry]
    elif change == "new-key":
        after.append(after[0].replace(RETAINED, APP))
    elif change == "same-name-replacement":
        after[0] = after[0].replace(RETAINED, APP)
    else:
        after = list(reversed(json.loads(prop["oldValue"])))
    prop["newValue"] = json.dumps(after)
    assert not verify_cleanup(event, APP, REMOVED, RETAINED)["verified"]


def test_requires_distinct_key_ids_and_retained_key_on_both_sides():
    with pytest.raises(ValueError, match="distinct"):
        verify_cleanup(record(), APP, REMOVED, REMOVED)
    assert not verify_cleanup(record(), APP, REMOVED, APP)["verified"]
