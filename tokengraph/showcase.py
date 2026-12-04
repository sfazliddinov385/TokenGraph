"""Run the four local cases using the same detectors as the individual commands."""

from pathlib import Path
from html import escape
import json

from . import FIXTURES
from .experiments.ca_audit import FIXTURES as CA_EXAMPLES, audit_snapshot
from .containment import simulate
from .detector import hunt
from .events import Capture
from .exposure import ExposureCapture, analyze
from .hybrid import HybridCapture, correlate
from .lineage import DelegationCapture, trace
from .sessions import IdentityCapture, investigate


ROOT = Path(__file__).parent


def run() -> dict:
    mailbox = hunt(Capture.read(FIXTURES / "scenario_a.json"))
    identity = IdentityCapture.read(FIXTURES / "scenario_b.json")
    sessions = investigate(identity)
    exposure = ExposureCapture.read(FIXTURES / "scenario_c.json")
    residual = analyze(exposure)
    return {
        "A": {"mailbox_findings": mailbox},
        "B": {"sessions": sessions, "simulations": [simulate(identity, case, None) for case in sessions]},
        "C": {"exposure": residual,
              "delegation": trace(exposure, DelegationCapture.read(FIXTURES / "delegation_c.json"), residual)},
        "D": {"hybrid_findings": correlate(HybridCapture.read(FIXTURES / "scenario_d.json")),
              "policy_checks": [audit_snapshot(CA_EXAMPLES / name) for name in ("before.json", "after.json")]},
    }


def summary(cases: dict) -> str:
    lines = ["A. Mailbox forwarding"]
    for a in cases["A"]["mailbox_findings"]:
        lines.append(f"  A rule on {a['account']} forwards to {a['forward_to']} [{a['click_id']}, {a['grant_id']}, {a['rule_id']}]")
    lines.append("B. Suspicious session and shared-app cleanup")
    for b in cases["B"]["simulations"]:
        state = b["after_reviewed_cleanup"]
        lines.append(f"  Session revocation left {len(b['session_only']['remaining_entry_points'])} entry points. "
                     f"Reviewed cleanup left {len(state['remaining_entry_points'])}.")
        for app, count in state["app_users_with_access"].items():
            lines.append(f"  {app}: {count} modeled users retain access [{b['app_snapshots'][app]}].")
    lines.append("C. Delegated access after revocation")
    for chain in cases["C"]["delegation"]["chains"]:
        lines.append("  " + " -> ".join(node[1] for node in chain["nodes"]))
        scopes = chain["scopes_outside_baseline"]
        names = "unknown" if scopes is None else ", ".join(scopes) or "none"
        lines.append(f"  Scopes outside baseline: {names} [{chain['scope_baseline_id']}]")
    for mismatch in cases["C"]["delegation"]["audience_mismatches"]:
        lines.append(f"  Token audience differed from requested service [{mismatch['request_id']}, HTTP {mismatch['status']}].")
    for alert in cases["C"]["exposure"]["alerts"]:
        lines.append(f"  {alert['operation']} at {alert['time']}, {alert['seconds_after_revocation']/60:g} minutes after revocation [{alert['correlation_id']}].")
    lines.append("D. Windows device and cloud sign-ins")
    for d in cases["D"]["hybrid_findings"]:
        lines.append(f"  {d['finding']} on {d['device']}: {d['endpoint_os']} on the managed network, "
                     f"{d['cloud_os']} on the external network [{d['endpoint_event']}, {d['cloud_event']}, {d['correlation_id']}].")
    for audit in cases["D"]["policy_checks"]:
        lines.append(f"  {audit['snapshot']}: " + ", ".join(row["status"] for row in audit["checks"]) + f" ({audit['engine']})")
    return "\n".join(lines)


def html_report(cases: dict) -> str:
    sections = []
    for line in summary(cases).splitlines():
        if not line.startswith("  "):
            sections.append((line[0], line[3:], []))
        else:
            sections[-1][2].append(line.strip())
    blocks = []
    for key, heading, details in sections:
        items = "".join(f"<li>{escape(item)}</li>" for item in details)
        data = escape(json.dumps(cases[key], indent=2))
        blocks.append(f"<section><h2>Scenario {key} &middot; {escape(heading)}</h2><ul>{items}</ul>"
                      f"<details><summary>Inspect evidence</summary><pre>{data}</pre></details></section>")
    return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>TokenGraph V3 investigation report</title><style>
body{font:17px/1.55 system-ui,sans-serif;color:#202926;background:#faf9f5;max-width:54rem;margin:3rem auto;padding:0 1.2rem}
h1,h2{font-family:Georgia,serif;line-height:1.2}h1{font-size:2.3rem}section{padding:1rem 0;border-top:1px solid #abb5a9}
li{margin:.4rem 0}summary{color:#285342;cursor:pointer;font-weight:600}pre{overflow:auto;background:#eeeee9;padding:1rem;font-size:.82rem}
</style></head><body><main><h1>TokenGraph V3 investigation report</h1>
<p>Four local investigations using synthetic log records. Containment results show projected changes after analyst approval.</p>""" + "".join(blocks) + "</main></body></html>\n"
