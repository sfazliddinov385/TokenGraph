"""Build a review packet from the matched source events."""

import hashlib
import json
import re
from datetime import UTC
from pathlib import Path
from tempfile import TemporaryDirectory

from .detector import hunt
from .events import Capture, Click, Grant, InboxRule


PLAN = Path(__file__).with_name("review-plan.ps1")
MAILBOX_SCOPES = {"Mail.ReadWrite", "MailboxSettings.ReadWrite"}


def evidence(case: dict, events: dict) -> list[tuple[str, str, str]]:
    click, grant, rule = (events[case[key]] for key in ("click_id", "grant_id", "rule_id"))
    if not (isinstance(click, Click) and isinstance(grant, Grant) and isinstance(rule, InboxRule)):
        raise ValueError("Evidence types do not match the finding")
    if not (click.user == grant.user == rule.user == case["account"]
            and grant.session_id == rule.session_id == case["session_id"]
            and grant.app_id == case["app_id"] and rule.forward_to == case["forward_to"]
            and click.verdict == "phishing" and MAILBOX_SCOPES.intersection(grant.scopes)):
        raise ValueError("Finding does not match its source records")
    timeline = []
    for event, key, detail in (
        (click, "click_time", "Email security recorded a click and classified the link as phishing."),
        (grant, "grant_time", f"The account granted {', '.join(sorted(MAILBOX_SCOPES.intersection(grant.scopes)))} to {grant.app_id}."),
        (rule, "rule_time", f"A new mailbox rule forwards messages to {rule.forward_to}."),
    ):
        time = event.time.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
        if time != case[key]:
            raise ValueError(f"Timestamp disagrees with source event {event.event_id}")
        timeline.append((time, detail, event.event_id))
    return timeline


def _markdown(value: str) -> str:
    # Keep identifiers and other source values from becoming markup in the report.
    return re.sub(r"([\\`*_{}\[\]()<>#+!|~])", r"\\\1", " ".join(value.splitlines()))


def packet(case: dict, events: dict) -> dict[str, str]:
    timeline = evidence(case, events)
    account, session = case["account"], case["session_id"]
    title = f"Review external mailbox forwarding for {account}"
    status = "Open for investigation. Check whether the grant and forwarding were authorized."
    steps = [
        {"step": 1, "target": account, "evidence_id": case["grant_id"],
         "review": "Confirm the account and incident with its owner before revoking sign-in sessions.",
         "command": "Revoke-MgUserSignInSession -UserId $verifiedUserId"},
        {"step": 2, "target": case["app_id"], "evidence_id": case["grant_id"],
         "review": "Verify the user-specific delegated grant, its scopes, and its directory object ID.",
         "command": "Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId $verifiedGrantId"},
        {"step": 3, "target": case["forward_to"], "evidence_id": case["rule_id"],
         "review": "Export the rule settings. Confirm the mailbox, rule identity, and destination before disabling it.",
         "command": "Disable-InboxRule -Identity $verifiedMailboxRuleIdentity"},
    ]
    follow_up = "Recheck the mailbox rule, delegated grant, and subsequent activity after any approved change."
    lines = [f"# {_markdown(title)}", "", status, "", f"Matched session: {_markdown(session)}",
             "", "## Evidence timeline (UTC)", ""]
    plain = [status, f"Account: {account}", f"Session: {session}", "", "Evidence timeline (UTC)"]
    for time, detail, ref in timeline:
        lines.append(f"- {_markdown(time)} — {_markdown(detail)} Source: {_markdown(ref)}")
        plain.append(f"{time} | {detail} [{ref}]")
    lines.extend(["", "## Proposed response", ""])
    plain.extend(["", "Proposed response"])
    for step in steps:
        text = f"{step['review']} Target: {step['target']}. Source: {step['evidence_id']}."
        lines.append(f"{step['step']}. {_markdown(text)}")
        plain.append(f"{step['step']}. {text}")
    lines.extend(["", follow_up])
    plain.extend(["", follow_up])
    ticket = {"short_description": title, "description": "\n".join(plain)}
    return {
        "incident-report.md": "\n".join(lines) + "\n",
        "servicenow.json": json.dumps(ticket, ensure_ascii=False, indent=2) + "\n",
        "proposed-actions.json": json.dumps(steps, ensure_ascii=False, indent=2) + "\n",
        "review-plan.ps1": PLAN.read_text(encoding="utf-8"),
    }


def export_cases(capture: Capture, output: Path) -> list[Path]:
    findings = hunt(capture)
    events = {event.event_id: event for event in capture.events}
    output.mkdir(parents=True, exist_ok=True)
    paths = []
    for case in findings:
        paths.append(save_packet(output, "TG", packet(case, events)))
    return paths


def save_packet(output: Path, prefix: str, files: dict[str, str]) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:24]
    dest = output / f"{prefix}-{digest}"
    with TemporaryDirectory(dir=output) as tmp:
        stage = Path(tmp) / "packet"
        stage.mkdir()
        for name, content in files.items():
            (stage / name).write_bytes(content.encode("utf-8"))
        if not dest.exists():
            try:
                stage.rename(dest)
            except OSError:
                if not dest.is_dir():
                    raise
        if not all((dest / n).is_file() and (dest / n).read_bytes() == s.encode("utf-8")
                   for n, s in files.items()):
            raise ValueError(f"Existing case files changed in {dest}. Select a new output folder.")
    return dest
