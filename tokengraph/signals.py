"""Detect normalized identity and resource activity using a reviewed lab baseline."""
from pathlib import Path
from typing import Literal

import duckdb
from pydantic import AwareDatetime, Field, model_validator

from . import FIXTURES
from .events import Identifier, Mailbox
from .exposure import by_id
from .sessions import Record

SAMPLE = FIXTURES / "behavior_sample.json"


class Activity(Record):
    id: Identifier
    time: AwareDatetime
    kind: Literal["device_code", "refresh", "grant", "credential", "download"]
    account: Mailbox
    session: Identifier
    app: Identifier
    success: bool
    asn: int | None = Field(default=None, gt=0)
    scopes: list[Identifier] = Field(default_factory=list)
    resource: Identifier | None = None

    @model_validator(mode="after")
    def resource_present(self):
        if self.kind in {"download", "credential"} and not self.resource:
            raise ValueError("Downloads and added credentials require an object ID")
        return self


class Baseline(Record):
    trusted_asns: list[int]
    first_party_apps: list[Identifier]
    approved_change_ids: list[Identifier]


class BehaviorCapture(Record):
    baseline: Baseline
    events: list[Activity]

    @classmethod
    def read(cls, path: Path):
        return cls.model_validate_json(path.read_bytes())


def detect(capture: BehaviorCapture) -> list[dict]:
    rows = [e.model_dump() for e in by_id(capture.events).values()]
    if not rows:
        return []
    baseline = capture.baseline
    with duckdb.connect() as db:
        db.execute("""
            CREATE TEMP TABLE activity AS SELECT a.*,
                coalesce(a.asn > 0 AND NOT list_contains(?::BIGINT[], a.asn), false) AS unfamiliar,
                list_contains(?::VARCHAR[], a.app) AS first_party,
                list_contains(?::VARCHAR[], a.id) AS approved
            FROM unnest(?::STRUCT(
                id VARCHAR, time TIMESTAMPTZ, kind VARCHAR, account VARCHAR, session VARCHAR,
                app VARCHAR, success BOOLEAN, asn BIGINT, scopes VARCHAR[], resource VARCHAR
            )[]) AS input(a)
        """,
                   [baseline.trusted_asns, baseline.first_party_apps, baseline.approved_change_ids, rows])
        columns = db.execute((FIXTURES / "behavior.sql").read_text(encoding="utf-8"))
        return [dict(zip(("rule", "account", "session", "app", "evidence"), row, strict=True)) for row in columns.fetchall()]
