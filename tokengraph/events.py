from pathlib import Path
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints


Identifier = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Mailbox = Annotated[str, StringConstraints(
    strip_whitespace=True, to_lower=True, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
)]


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: Identifier
    time: AwareDatetime
    user: Mailbox


class Click(Event):
    kind: Literal["click"]
    verdict: Literal["phishing", "benign", "unknown"]


class Grant(Event):
    kind: Literal["grant"]
    session_id: Identifier
    app_id: Identifier
    scopes: list[Identifier] = Field(min_length=1)


class InboxRule(Event):
    kind: Literal["inbox_rule"]
    session_id: Identifier
    # Null covers rules that only sort, move, or tag messages.
    forward_to: Mailbox | None


LabEvent = Annotated[Click | Grant | InboxRule, Field(discriminator="kind")]


class Capture(BaseModel):
    model_config = ConfigDict(extra="forbid")

    internal_domains: list[Annotated[str, StringConstraints(
        strip_whitespace=True, to_lower=True, pattern=r"^[a-z0-9.-]+$"
    )]] = Field(min_length=1)
    events: list[LabEvent]

    @classmethod
    def read(cls, path: Path) -> "Capture":
        return cls.model_validate_json(path.read_bytes())
