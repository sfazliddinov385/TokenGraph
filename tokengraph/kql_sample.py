"""Make a standalone Sentinel sample with the original UTC event times."""

import json
from datetime import UTC
from pathlib import Path

from . import FIXTURES
from .events import Capture


QUERY = Path(__file__).with_name("queries") / "phish_to_token.kql"


def scenario_query() -> str:
    capture = Capture.read(FIXTURES / "scenario_a.json")
    rows = []
    for event in capture.events:
        when = event.time.astimezone(UTC).isoformat()
        data = event.model_dump()
        text = [event.event_id, event.kind, event.user, data.get("verdict", ""),
                data.get("session_id", ""), data.get("app_id", ""), data.get("forward_to") or ""]
        fields = [f"datetime({when})", *(json.dumps(s) for s in text),
                  f"dynamic({json.dumps(data.get('scopes', []))})"]
        rows.append("    " + ", ".join(fields))
    table = ("let TokenGraphMailbox_CL = datatable(TimeGenerated:datetime, EventId:string, "
             "Kind:string, Account:string, Verdict:string, SessionId:string, AppId:string, "
             "ForwardTo:string, Scopes:dynamic) [\n" + ",\n".join(rows) + "\n];\n")
    latest = max(e.time for e in capture.events).astimezone(UTC).isoformat()
    query = QUERY.read_text(encoding="utf-8").replace("let as_of = now();", f"let as_of = datetime({latest});")
    return table + query
