from pathlib import Path

import duckdb

from .events import Capture, Click, Grant, InboxRule


QUERY = Path(__file__).with_name("phish_to_mailbox.sql")


def hunt(capture: Capture) -> list[dict]:
    # Replayed log records should neither multiply alerts nor replace evidence.
    seen = {}
    clicks, grants, rules = [], [], []
    for event in capture.events:
        if event.event_id in seen:
            if event != seen[event.event_id]:
                raise ValueError(f"Conflicting records for event {event.event_id}")
            continue
        seen[event.event_id] = event
        common = (event.event_id, event.time, event.user)
        if isinstance(event, Click):
            clicks.append((*common, event.verdict))
        elif isinstance(event, Grant):
            grants.append((*common, event.session_id, event.app_id, event.scopes))
        elif isinstance(event, InboxRule):
            rules.append((*common, event.session_id, event.forward_to))

    with duckdb.connect(":memory:") as db:
        db.execute("SET TimeZone = 'UTC'")
        db.execute("CREATE TABLE clicks (id VARCHAR, ts TIMESTAMPTZ, upn VARCHAR, verdict VARCHAR)")
        db.execute("CREATE TABLE grants (id VARCHAR, ts TIMESTAMPTZ, upn VARCHAR, session_id VARCHAR, app_id VARCHAR, scopes VARCHAR[])")
        db.execute("CREATE TABLE inbox_rules (id VARCHAR, ts TIMESTAMPTZ, upn VARCHAR, session_id VARCHAR, forward_to VARCHAR)")
        if clicks:
            db.executemany("INSERT INTO clicks VALUES (?, ?, ?, ?)", clicks)
        if grants:
            db.executemany("INSERT INTO grants VALUES (?, ?, ?, ?, ?, ?)", grants)
        if rules:
            db.executemany("INSERT INTO inbox_rules VALUES (?, ?, ?, ?, ?)", rules)
        result = db.execute(QUERY.read_text(encoding="utf-8"), [capture.internal_domains])
        columns = [column[0] for column in result.description]
        return [dict(zip(columns, row, strict=True)) for row in result.fetchall()]
