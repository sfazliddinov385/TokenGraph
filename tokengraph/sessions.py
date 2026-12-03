"""Investigate sign-in pairs and their related directory changes."""

from datetime import timedelta
from pathlib import Path
from typing import Annotated, Literal

import duckdb
import networkx as nx
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator

from .events import Identifier, Mailbox


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SignIn(Record):
    Id: Identifier
    CorrelationId: Identifier
    TimeGenerated: AwareDatetime
    UserPrincipalName: Mailbox
    SessionId: str
    IPAddress: IPvAnyAddress
    AutonomousSystemNumber: int | None = Field(default=None, ge=1, le=4294967295)
    ResultType: str
    ClientAppUsed: str
    AuthenticationProtocol: str


class Change(Record):
    id: Identifier
    time: AwareDatetime
    user: Mailbox
    session: Identifier
    kind: Literal["device", "mfa", "app_secret"]
    resource: Identifier
    app: Identifier | None = None
    # A separate analyst verification record, when the audit event has been confirmed.
    confirmation_record: Identifier | None = None

    @model_validator(mode="after")
    def check_owner(self):
        if (self.kind == "app_secret") != (self.app is not None):
            raise ValueError("An app secret requires its owning app ID")
        return self


class AppSnapshot(Record):
    id: Identifier
    app: Identifier
    active_users: int = Field(ge=0)
    roles: list[Identifier]
    # In this lab each legitimate user belongs to one credential cohort.
    credential_users: dict[Identifier, Annotated[int, Field(ge=0)]] | None = None
    # Successful service principal sign-ins grouped by key within a reviewed observation window.
    key_signins: dict[Identifier, Annotated[int, Field(ge=0)]] | None = None
    owner_verified_unused_keys: set[Identifier] = Field(default_factory=set)

    @model_validator(mode="after")
    def check_cohort_total(self):
        if self.credential_users is not None and sum(self.credential_users.values()) != self.active_users:
            raise ValueError("Credential cohorts must account for all active app users")
        return self


class IdentityCapture(Record):
    trusted_asns: set[int]
    account_tiers: dict[Mailbox, Literal["standard", "privileged", "break_glass"]] = Field(default_factory=dict)
    signins: list[SignIn]
    changes: list[Change]
    app_snapshots: list[AppSnapshot]

    @model_validator(mode="after")
    def unique_records(self):
        for items, key in [(self.signins, "Id"), (self.changes, "id"), (self.app_snapshots, "app")]:
            seen = {}
            for item in items:
                value = getattr(item, key)
                if value in seen and seen[value] != item:
                    raise ValueError(f"Conflicting identity records for {value}")
                seen[value] = item
        return self

    @classmethod
    def read(cls, path: Path):
        return cls.model_validate_json(path.read_bytes())


def session_pairs(capture: IdentityCapture) -> list[tuple[str, str]]:
    rows = [(s.Id, s.TimeGenerated, s.UserPrincipalName, s.SessionId, str(s.IPAddress),
             s.AutonomousSystemNumber, s.ClientAppUsed.lower())
            for s in {s.Id: s for s in capture.signins}.values()
            if s.ResultType == "0" and s.SessionId.strip() and s.AutonomousSystemNumber]
    if not rows:
        return []
    with duckdb.connect() as db:
        db.execute("CREATE TABLE signin (id VARCHAR, ts TIMESTAMPTZ, account VARCHAR, session VARCHAR, ip VARCHAR, asn BIGINT, client VARCHAR)")
        db.executemany("INSERT INTO signin VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        return db.execute("""
            SELECT a.id, b.id FROM signin a JOIN signin b
              ON a.account = b.account AND a.session = b.session
             AND (a.ts < b.ts OR (a.ts = b.ts AND a.id < b.id))
             AND b.ts <= a.ts + INTERVAL '15 minutes'
            WHERE a.ip <> b.ip AND a.asn <> b.asn
              AND (a.client = 'browser' OR b.client = 'browser')
              AND NOT (list_contains($trusted::BIGINT[], a.asn) AND list_contains($trusted::BIGINT[], b.asn))
            ORDER BY b.ts, a.id, b.id
        """, {"trusted": sorted(capture.trusted_asns)}).fetchall()


def investigate(capture: IdentityCapture) -> list[dict]:
    signins = {s.Id: s for s in capture.signins}
    snapshots = {s.app: s for s in capture.app_snapshots}
    cases = {}
    for first, second in session_pairs(capture):
        signin = signins[first]
        key = (signin.UserPrincipalName, signin.SessionId)
        cases.setdefault(key, set()).update((first, second))
    reports = []
    for (user, session), refs in sorted(cases.items()):
        records = sorted((signins[r] for r in refs), key=lambda r: (r.TimeGenerated, r.Id))
        start = records[0].TimeGenerated
        end = records[-1].TimeGenerated + timedelta(hours=24)
        graph = nx.MultiDiGraph()
        account_node, session_node = ("user", user), ("session", session)
        for row in records:
            graph.add_edge(account_node, session_node, key=row.Id, relation="signed in", evidence=row.Id)
        changes = [c for c in {c.id: c for c in capture.changes}.values()
                   if c.user == user and c.session == session and start <= c.time <= end]
        for c in sorted(changes, key=lambda x: (x.time, x.id)):
            resource = (c.kind, c.app, c.resource) if c.app else (c.kind, c.resource)
            graph.add_edge(session_node, resource, key=c.id, relation="directory change", evidence=c.id)
            if c.app:
                app_node = ("app", c.app)
                graph.add_edge(resource, app_node, key=c.id, relation="credential for", evidence=c.id)
                snapshot = snapshots.get(c.app)
                if snapshot:
                    for role in snapshot.roles:
                        graph.add_edge(app_node, ("role", role), key=snapshot.id,
                                       relation="assigned role", evidence=snapshot.id)
        paths = [nx.shortest_path(graph, account_node, node) for node in sorted(graph)
                 if node[0] == "role"]
        reports.append({
            "user": user, "session": session,
            "signin_ids": [r.Id for r in records],
            "correlation_ids": [r.CorrelationId for r in records],
            "untrusted_device_code_ids": [r.Id for r in records if r.AuthenticationProtocol.lower() == "devicecode"
                                          and r.AutonomousSystemNumber not in capture.trusted_asns],
            "edges": [{"source": u, "target": v, **attrs} for u, v, attrs in graph.edges(data=True)],
            "role_paths": paths,
            "changes": [c.model_dump(mode="json") for c in sorted(changes, key=lambda x: (x.time, x.id))],
        })
    return reports
