"""Compare a modeled revocation window with observed resource activity."""

from datetime import UTC
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, Field, model_validator

from .events import Identifier, Mailbox
from .sessions import Record


class Revocation(Record):
    id: Identifier
    account: Mailbox
    session: Identifier
    time: AwareDatetime


class PasswordReset(Record):
    """A completed password reset recorded for an account."""

    id: Identifier
    account: Mailbox
    time: AwareDatetime


class AccessToken(Record):
    id: Identifier
    issuance_event: Identifier
    account: Mailbox
    session: Identifier
    audience: Identifier
    issued: AwareDatetime
    expires: AwareDatetime
    mode: Literal["expiry", "cae"]

    @model_validator(mode="after")
    def positive_lifetime(self):
        if self.issued >= self.expires:
            raise ValueError("A token must expire after issuance")
        return self


class Enforcement(Record):
    id: Identifier
    revocation_id: Identifier
    token_id: Identifier
    audience: Identifier
    time: AwareDatetime


class Call(Record):
    id: Identifier
    correlation_id: Identifier
    time: AwareDatetime
    token_id: Identifier | None
    audience: Identifier
    operation: Identifier
    status: int = Field(ge=100, le=599)


def by_id(records):
    index = {}
    for record in records:
        if record.id in index and index[record.id] != record:
            raise ValueError(f"Conflicting records for ID {record.id}")
        index[record.id] = record
    return index


class ExposureCapture(Record):
    revocation: Revocation
    password_resets: list[PasswordReset] = Field(default_factory=list)
    tokens: list[AccessToken]
    enforcement: list[Enforcement]
    calls: list[Call]

    @classmethod
    def read(cls, path: Path):
        return cls.model_validate_json(path.read_bytes())


def utc(ts):
    return ts.astimezone(UTC).isoformat().replace("+00:00", "Z")


def analyze(capture: ExposureCapture) -> dict:
    revoke = capture.revocation
    tokens = by_id(capture.tokens)
    calls = by_id(capture.calls)
    acknowledgements = by_id(capture.enforcement)
    resets = sorted(by_id(capture.password_resets).values(), key=lambda reset: (reset.time, reset.id))
    affected = {t.id: t for t in tokens.values() if t.account == revoke.account
                and t.session == revoke.session and t.issued < revoke.time}
    effective = {}
    for ack in sorted(acknowledgements.values(), key=lambda a: (a.time, a.id)):
        token = affected.get(ack.token_id)
        if (token and token.mode == "cae" and ack.revocation_id == revoke.id
                and ack.audience == token.audience and revoke.time <= ack.time < token.expires):
            effective.setdefault(token.id, ack)
    windows, alerts = [], []
    for token in sorted(affected.values(), key=lambda t: t.id):
        ack = effective.get(token.id)
        end = ack.time if ack else token.expires
        windows.append({"token_id": token.id, "audience": token.audience,
                        "issued_event": token.issuance_event, "mode": token.mode,
                        "window_seconds": max(0.0, (end - revoke.time).total_seconds()),
                        "ends_at": utc(end), "basis": "resource enforcement" if ack else "token expiry",
                        "enforcement_event": ack.id if ack else None})
    for call in sorted(calls.values(), key=lambda c: (c.time, c.id)):
        token = affected.get(call.token_id)
        if not token or call.time <= revoke.time or not 200 <= call.status < 300:
            continue
        ack = effective.get(token.id)
        end = ack.time if ack else token.expires
        alerts.append({"severity": "critical", "event_id": call.id, "correlation_id": call.correlation_id,
                       "time": utc(call.time), "seconds_after_revocation": (call.time - revoke.time).total_seconds(),
                       "token_id": token.id, "issuance_event": token.issuance_event,
                       "audience": call.audience, "audience_matches": call.audience == token.audience,
                       "operation": call.operation, "status": call.status,
                       "inside_modeled_window": call.time < end and call.audience == token.audience})
        prior_resets = [reset.id for reset in resets if reset.account == token.account
                        and token.issued < reset.time < call.time and call.audience == token.audience]
        if prior_resets:
            alerts[-1]["password_reset_events"] = prior_resets
    return {"account": revoke.account, "session": revoke.session, "revocation_event": revoke.id,
            "revoked_at": utc(revoke.time), "windows": windows, "alerts": alerts}


def summary(result: dict) -> str:
    lines = [f"{result['account']} | Session {result['session']} revoked at {result['revoked_at']} [{result['revocation_event']}]"]
    for window in result["windows"]:
        lines.append(f"  {window['audience']}: {window['window_seconds'] / 60:g} minutes to {window['basis']} [{window['token_id']}]")
    lines.append(f"Successful calls linked to pre-revocation tokens: {len(result['alerts'])}")
    for a in result["alerts"]:
        lines.append(f"  CRITICAL {a['time']} | {a['operation']} | {a['seconds_after_revocation'] / 60:g} minutes after revocation "
                     f"| HTTP {a['status']} | {a['token_id']} [{a['correlation_id']}]")
        if not a["inside_modeled_window"]:
            lines.append("    Observed success disagrees with the modeled time window or token audience.")
        if a.get("password_reset_events"):
            lines.append("    The access token was issued before these password resets: "
                         + ", ".join(a["password_reset_events"]))
    return "\n".join(lines)
