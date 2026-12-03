"""Trace a delegated token only when the capture records its parent request."""

from pathlib import Path

import networkx as nx
from pydantic import AwareDatetime, Field

from .events import Identifier, Mailbox
from .exposure import ExposureCapture, by_id
from .sessions import Record


class Delegation(Record):
    id: Identifier
    account: Mailbox
    session: Identifier
    agent: Identifier
    token_audience: Identifier
    time: AwareDatetime


class AgentRequest(Record):
    id: Identifier
    grant_id: Identifier
    agent: Identifier
    resource: Identifier
    time: AwareDatetime
    status: int = Field(ge=100, le=599)


class DownstreamIssue(Record):
    id: Identifier
    request_id: Identifier
    token_id: Identifier
    scopes: set[Identifier]


class ScopeBaseline(Record):
    id: Identifier
    account: Mailbox
    agent: Identifier
    audience: Identifier
    scopes: set[Identifier]


class DelegationCapture(Record):
    grants: list[Delegation]
    requests: list[AgentRequest]
    issues: list[DownstreamIssue]
    baselines: list[ScopeBaseline]

    @classmethod
    def read(cls, path: Path):
        return cls.model_validate_json(path.read_bytes())


def trace(capture: ExposureCapture, delegated: DelegationCapture, exposure: dict) -> dict:
    grants, requests = by_id(delegated.grants), by_id(delegated.requests)
    tokens = by_id(capture.tokens)
    baselines = {}
    for baseline in by_id(delegated.baselines).values():
        key = (baseline.account, baseline.agent, baseline.audience)
        if key in baselines:
            raise ValueError("Ambiguous scope baselines for one account, agent and audience")
        baselines[key] = baseline
    mismatch, chains = [], []
    matched = {}
    for req in sorted(requests.values(), key=lambda r: (r.time, r.id)):
        grant = grants.get(req.grant_id)
        if (grant is None or grant.account != capture.revocation.account or grant.session != capture.revocation.session
                or grant.agent != req.agent or req.time < grant.time):
            continue
        if req.resource != grant.token_audience:
            mismatch.append({"request_id": req.id, "grant_id": grant.id, "expected": grant.token_audience,
                             "observed": req.resource, "status": req.status})
        if 200 <= req.status < 300:
            matched[req.id] = grant
    windows = {w["token_id"]: w for w in exposure["windows"]}
    for issue in sorted(by_id(delegated.issues).values(), key=lambda r: r.id):
        grant = matched.get(issue.request_id)
        tok = tokens.get(issue.token_id)
        if grant is None or tok is None:
            continue
        req = requests[issue.request_id]
        if (tok.issuance_event != issue.id or tok.account != grant.account or tok.session != grant.session
                or tok.issued < req.time):
            continue
        path = [("account", grant.account), ("session", grant.session), ("agent", grant.agent),
                ("MCP", req.resource), ("token", tok.id), ("API", tok.audience)]
        graph = nx.DiGraph()
        for src, dst, ref in zip(path[:-1], path[1:], [grant.id, grant.id, req.id, issue.id, tok.issuance_event], strict=True):
            graph.add_edge(src, dst, evidence=ref)
        observed = [a["event_id"] for a in exposure["alerts"] if a["token_id"] == tok.id and a["audience_matches"]]
        base = baselines.get((grant.account, grant.agent, tok.audience))
        window = windows.get(tok.id)
        nodes = nx.shortest_path(graph, path[0], path[-1])
        chains.append({"nodes": nodes, "edge_evidence": [graph[a][b]["evidence"] for a, b in zip(nodes[:-1], nodes[1:], strict=True)],
                       "scope_baseline_id": base.id if base else None,
                       "scopes_outside_baseline": sorted(issue.scopes - base.scopes) if base else None,
                       "modeled_seconds_after_revocation": window["window_seconds"] if window else None,
                       "observed_post_revocation_event_ids": observed})
    return {"chains": chains, "audience_mismatches": mismatch}
