"""Build four evidence-linked response packets from the bundled investigations."""
import json

import duckdb

from . import FIXTURES
from .experiments.ca_audit import FIXTURES as CA_EXAMPLES
from .events import Capture
from .handoff import PLAN, packet, save_packet
from .experiments.policy_coverage import compare
from .showcase import run


COMMANDS = {
    "revoke_session": "Revoke-MgUserSignInSession -UserId $verifiedUserId",
    "remove_device": "Remove-MgDevice -DeviceId $verifiedDirectoryDeviceObjectId",
    "remove_mfa": "Remove-MgUserAuthenticationMicrosoftAuthenticatorMethod -UserId $verifiedUserId -MicrosoftAuthenticatorAuthenticationMethodId $verifiedAuthenticatorMethodId",
    "remove_app_secret": "Remove-MgApplicationPassword -ApplicationId $verifiedApplicationObjectId -KeyId $verifiedUnusedKeyId",
    "review_grant": "Get-MgOauth2PermissionGrant -Filter \"principalId eq '$verifiedDirectoryUserId'\"",
    "disable_device": "Update-MgDevice -DeviceId $verifiedDirectoryDeviceObjectId -BodyParameter @{accountEnabled=$false}",
}
REVIEWS = {
    "revoke_session": "Verify the affected user. Revocation applies to the user's sign-in sessions.",
    "remove_device": "Confirm the rogue registration and resolve its directory object ID.",
    "remove_mfa": "Verify ownership, exact method ID and type. This command applies only to a Microsoft Authenticator method.",
    "remove_app_secret": "Confirm the application and key ID. Check service principal sign-ins and verify dependencies with the app owner.",
    "review_grant": "Inspect the user's delegated grants and affected resource. Continue monitoring issued tokens until enforcement or expiry.",
    "disable_device": "Confirm ownership and corroborate the device finding before considering disablement. Review impact with the device owner.",
}


def dumps(value):
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def source_rows(case):
    raw = json.loads((FIXTURES / f"scenario_{case.lower()}.json").read_bytes())
    groups = list(raw.values())
    if case == "C":
        groups.extend(json.loads((FIXTURES / "delegation_c.json").read_bytes()).values())
    index = {}
    for group in groups:
        for row in group if isinstance(group, list) else [group]:
            if not isinstance(row, dict):
                continue
            for key in ("event_id", "id", "Id", "issuance_event", "CorrelationId", "correlation_id"):
                if key in row:
                    index.setdefault(row[key], []).append(row)
    if case == "D":
        for stage in ("before", "after"):
            policies = json.loads((CA_EXAMPLES / f"extended-{stage}.json").read_bytes())
            for p in policies["value"]:
                index[stage + "/" + p["id"]] = [p]
    return index


def action(op, owner, target, evidence, decision="review"):
    return {"operation":op, "owner":owner, "target":target, "evidence_id":evidence,
            "decision":decision, "review":REVIEWS[op], "command":COMMANDS[op] if decision != "block" else ""}


def check_plan(before, steps, expected):
    # Match the scoped identity and the operation. Removing a key on a different
    # app or reviewing a grant must never close a modeled path.
    types = {"session":"revoke_session", "device":"remove_device", "mfa":"remove_mfa", "app_secret":"remove_app_secret"}
    inputs = [{"operation":types[kind], "owner":owner, "target":target} for kind, owner, target in before]
    accepted = [{k:s[k] for k in ("operation","owner","target")} for s in steps if s["decision"] in {"allow","review"}]
    with duckdb.connect() as db:
        remaining = db.execute("""
            SELECT r.owner, r.target FROM unnest(?::STRUCT(operation VARCHAR, owner VARCHAR, target VARCHAR)[]) AS paths(r)
            WHERE NOT EXISTS (
                SELECT 1 FROM unnest(?::STRUCT(operation VARCHAR, owner VARCHAR, target VARCHAR)[]) AS plan(a)
                WHERE r.operation=a.operation AND r.owner=a.owner AND r.target=a.target)
            ORDER BY r.owner,r.target
        """, [inputs, accepted]).fetchall()
    if remaining != sorted((owner,target) for _,owner,target in expected):
        raise ValueError("Generated containment plan disagrees with the persistence graph")
    return len(remaining)


def make_case(case, result):
    notes, steps = [], []
    if case == "A":
        finding, = result["mailbox_findings"]
        capture = Capture.read(FIXTURES / "scenario_a.json")
        original = packet(finding, {e.event_id:e for e in capture.events})
        title = "External mailbox forwarding"
        for step in json.loads(original["proposed-actions.json"]):
            steps.append({**step, "owner":finding["account"], "decision":"review"})
        notes.append((f"{finding['account']} granted {finding['app_id']} access and created a rule forwarding mail to {finding['forward_to']}.",
                      [finding[k] for k in ("click_id","grant_id","rule_id")]))
    if case == "B":
        session, = result["sessions"]
        sim, = result["simulations"]
        title = "Suspicious session and shared application credential"
        notes.append((f"Two sign-ins used session {session['session']} on different networks.",
                      session["signin_ids"] + session["correlation_ids"]))
        for current in sim["actions"]:
            steps.append(action(current["operation"],current["owner"],current["target"],current["source_event_id"],current["decision"]))
        after = sim["after_reviewed_cleanup"]
        count = check_plan(sim["before"]["remaining_entry_points"], steps, after["remaining_entry_points"])
        refs = [s["evidence_id"] for s in steps]
        notes.append((f"Session revocation alone leaves {len(sim['session_only']['remaining_entry_points'])} modeled entry points. Applying the reviewed plan leaves {count}.", refs))
        for app, users in after["app_users_with_access"].items():
            before = sim["before"]["app_users_with_access"][app]
            notes.append((f"{app} retains {users} of {before} modeled users after cleanup.",[sim["app_snapshots"][app]]))
        notes.append(("Policy blocks deleting the shared app and locking the account.", refs))
    if case == "C":
        exp = result["exposure"]
        title = "Delegated resource access after session revocation"
        for alert in exp["alerts"]:
            notes.append((f"{alert['operation']} returned HTTP {alert['status']} {alert['seconds_after_revocation']/60:g} minutes after revocation.",
                          [exp["revocation_event"],alert["issuance_event"],alert["event_id"],alert["correlation_id"]]))
        for w in exp["windows"]:
            refs = [exp["revocation_event"],w["issued_event"]]
            if w["enforcement_event"]:
                refs.append(w["enforcement_event"])
            notes.append((f"{w['audience']} has a modeled exposure window of {w['window_seconds']/60:g} minutes based on {w['basis']}.", refs))
        for chain in result["delegation"]["chains"]:
            notes.append(("Delegation: " + " -> ".join(n[1] for n in chain["nodes"]) +
                          ". Scopes outside the recorded baseline: " + ", ".join(chain["scopes_outside_baseline"] or []) + ".",
                          [*chain["edge_evidence"],chain["scope_baseline_id"]]))
        steps.append(action("review_grant", exp["account"], exp["session"], exp["revocation_event"]))
    if case == "D":
        d, = result["hybrid_findings"]
        title = "Possible device token replay"
        notes.append((f"The same device {d['device']} appears on {d['endpoint_os']} and {d['cloud_os']} for {d['account']}. Confirm ownership and network history.",
                      [d["endpoint_event"],d["cloud_event"],d["correlation_id"]]))
        steps.append(action("disable_device",d["account"],d["device"],d["cloud_event"]))
        for stage, report in zip(("before", "after"), compare(), strict=True):
            for check in report["checks"]:
                refs = [stage+"/"+p for p in check["policy_ids"]]
                # An unmatched policy can itself be the cause of a gap. Cite its snapshot.
                if not refs:
                    refs = [stage+"/snapshot"]
                notes.append((f"{stage.title()} policy check: {check['requirement']} — {check['status']}. " +
                              (check["recommended_change"] or ""), refs))
    return title, notes, steps


def packet_files(case, result):
    title, notes, steps = make_case(case,result)
    sources = source_rows(case)
    if case == "D":
        for stage in ("before","after"):
            sources[stage+"/snapshot"] = json.loads((CA_EXAMPLES / f"extended-{stage}.json").read_bytes())["value"]
    refs = sorted({ref for _, ids in notes for ref in ids} | {s["evidence_id"] for s in steps})
    if not refs or any(not r or r not in sources for r in refs):
        raise ValueError(f"Unverified evidence in case {case}")
    timeline = [f"{line.strip()} [{', '.join(dict.fromkeys(ids))}]" for line, ids in notes]
    for i,s in enumerate(steps,1):
        s["step"] = i
    actions = [f"{s['step']}. {s['decision']} | {s['target']} | {s['review']} [{s['evidence_id']}]"
               + ("\n   " + s["command"] if s.get("command") else "") for s in steps]
    description = "\n".join(["Synthetic lab case "+case, "", *timeline, "", "Proposed response", *actions])
    ticket = {"correlation_id":"TokenGraph-V3-"+case, "short_description":title,"description":description}
    # Commands are script blocks for inspection only. The generated file emits
    # their text and has no invocation operator or tenant connection.
    script = ["# Review the verified object mappings in proposed-actions.json before any change."]
    for s in steps:
        if s.get("command") and s["decision"] != "block":
            script.extend([f"# Step {s['step']} ({s['decision']})", "({ "+s["command"]+" }).ToString()"])
    return {"incident-report.md":f"# {title}\n\n"+description+"\n",
            "servicenow.json":dumps(ticket),"proposed-actions.json":dumps(steps),
            "evidence.json":dumps({ref:sources[ref] for ref in refs}),"containment-plan.ps1":"\n".join(script)+"\n",
            "review-plan.ps1":PLAN.read_text(encoding="utf-8")}


def export_suite(output, deliver=False):
    cases = run()
    paths = {case:save_packet(output, "TG-"+case, packet_files(case,result)) for case,result in cases.items()}
    result = {"packets":{case:str(path.resolve()) for case,path in paths.items()}}
    if deliver:
        from .experiments.sir_mock import deliver_suite
        result["receipts"] = deliver_suite([json.loads((p/"servicenow.json").read_bytes()) for p in paths.values()])
    return result
