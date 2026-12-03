import json
from pathlib import Path
import shutil
import subprocess

import pytest

from tokengraph.case_delivery import check_plan, export_suite
from tokengraph.sir_mock import deliver_suite, TicketStore


def test_four_packets_are_received_read_back_and_auditable(tmp_path):
    first = export_suite(tmp_path, True)
    assert set(first["packets"]) == set("ABCD")
    assert [(r["post"],r["readback"]) for r in first["receipts"]] == [(201,200)]*4
    assert first["packets"] == export_suite(tmp_path)["packets"]
    plans = []
    for name in first["packets"].values():
        folder = Path(name)
        sources = json.loads((folder/"evidence.json").read_bytes())
        steps = json.loads((folder/"proposed-actions.json").read_bytes())
        ticket = json.loads((folder/"servicenow.json").read_bytes())
        assert all(s["evidence_id"] in sources and s["target"] in ticket["description"] for s in steps)
        plans.append(folder/"containment-plan.ps1")
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if shell:
        for plan in plans:
            # Executes the review renderer without any Graph modules or tenant credentials.
            result = subprocess.run([shell,"-NoProfile","-NonInteractive","-File",str(plan)],
                                    capture_output=True,text=True,check=True)
            assert "-Mg" in result.stdout


def test_omitted_action_or_wrong_owner_fails_cleanup_check():
    entries = [["app_secret", "shared", "key"]]
    for actions in ([],[dict(operation="remove_app_secret",owner="other",target="key",decision="review")]):
        with pytest.raises(ValueError,match="disagrees"):
            check_plan(entries,actions,[])
    blocked = [dict(operation="remove_app_secret",owner="shared",target="key",decision="block")]
    assert check_plan(entries,blocked,entries) == 1


def test_delivery_retry_and_conflict():
    ticket = {"correlation_id":"test","short_description":"Test","description":"Synthetic case"}
    first, second = deliver_suite([ticket,ticket])
    assert first["post"] == 201 and second["post"] == 200 and first["sys_id"] == second["sys_id"]
    store = TicketStore()
    store.post(ticket)
    assert store.post({**ticket,"description":"other"})[0] == 409
    assert store.get("missing")[0] == 404
    assert store.post({})[0] == 400
