"""Check two documented access requirements against a bounded lab policy model."""

from itertools import product
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


FIXTURES = Path(__file__).resolve().parents[1] / "ca_examples"
FINANCE = "11111111-1111-4111-8111-111111111111"
REGISTRATION = "urn:user:registersecurityinfo"
STRONG_MFA = "00000000-0000-0000-0000-000000000004"
CONTROLS = ("mfa", "phishing_resistant_mfa", "compliantDevice")
PLATFORMS = ("windows", "macOS", "linux")


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Audience(Model):
    includeUsers: list[Literal["All"]]


class Targets(Model):
    includeApplications: list[str] = Field(default_factory=list)
    excludeApplications: list[str] = Field(default_factory=list)
    includeUserActions: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def one_target_type(self):
        if bool(self.includeApplications) == bool(self.includeUserActions):
            raise ValueError("Choose an application scope or a user-action scope")
        if self.includeUserActions and self.excludeApplications:
            raise ValueError("Application exclusions on user-action policies are outside the lab model")
        return self


class Platforms(Model):
    includePlatforms: list[Literal["all", "windows", "macOS", "linux"]]
    excludePlatforms: list[Literal["windows", "macOS", "linux"]] = Field(default_factory=list)


class Conditions(Model):
    users: Audience
    applications: Targets
    clientAppTypes: list[Literal["all", "browser"]]
    platforms: Platforms | None = None


class Strength(Model):
    id: Literal["00000000-0000-0000-0000-000000000004"]


class Grant(Model):
    operator: Literal["AND", "OR"]
    builtInControls: list[Literal["mfa", "compliantDevice", "block"]] = Field(default_factory=list)
    authenticationStrength: Strength | None = None

    @model_validator(mode="after")
    def supported_controls(self):
        if not self.builtInControls and not self.authenticationStrength:
            raise ValueError("A grant control is required")
        if "block" in self.builtInControls and (len(self.builtInControls) != 1 or self.authenticationStrength):
            raise ValueError("Block must be the sole grant control")
        return self

    def controls(self):
        names = list(self.builtInControls)
        if self.authenticationStrength:
            names.append("phishing_resistant_mfa")
        return names


class Policy(Model):
    id: str = Field(min_length=1)
    displayName: str
    state: Literal["enabled", "disabled", "enabledForReportingButNotEnforced"]
    conditions: Conditions
    grantControls: Grant

    def applies(self, target: str, platform: str) -> bool:
        c = self.conditions
        if self.state != "enabled" or "All" not in c.users.includeUsers or not c.clientAppTypes:
            return False
        p = c.platforms
        if p and (platform in p.excludePlatforms or not {"all", platform}.intersection(p.includePlatforms)):
            return False
        scope = c.applications
        if target == REGISTRATION:
            return target in scope.includeUserActions
        return bool({"All", target}.intersection(scope.includeApplications)) and target not in scope.excludeApplications


class Snapshot(Model):
    value: list[Policy]

    @model_validator(mode="after")
    def unique_ids(self):
        if len({p.id for p in self.value}) != len(self.value):
            raise ValueError("Policy IDs must be unique")
        return self


def finite_check(grants, required):
    allowed = False
    for flags in product((False, True), repeat=len(CONTROLS)):
        state = dict(zip(CONTROLS, flags, strict=True), block=False)
        if state["phishing_resistant_mfa"] and not state["mfa"]:
            continue
        if all((all if g.operator == "AND" else any)(state[name] for name in g.controls()) for g in grants):
            allowed = True
            if not state[required]:
                return "gap"
    return "covered" if allowed else "blocked"


def solver_check(z3, grants, required):
    state = {name: z3.Bool(name) for name in CONTROLS}
    state["block"] = z3.BoolVal(False)
    solver = z3.Solver()
    solver.add(z3.Implies(state["phishing_resistant_mfa"], state["mfa"]))
    for g in grants:
        combine = z3.And if g.operator == "AND" else z3.Or
        solver.add(combine(*(state[name] for name in g.controls())))
    permitted = solver.check()
    if permitted == z3.unsat:
        return "blocked"
    solver.add(z3.Not(state[required]))
    outcome = solver.check()
    if permitted == z3.unknown or outcome == z3.unknown:
        raise ValueError("Z3 returned an inconclusive result")
    return "gap" if outcome == z3.sat else "covered"


def audit_snapshot(path: Path, require_z3: bool = False) -> dict:
    try:
        import z3
    except ModuleNotFoundError as exc:
        if exc.name != "z3" or require_z3:
            raise ValueError("Z3 is unavailable. Install the z3-solver package in this environment.") from exc
        z3 = None
    snapshot = Snapshot.model_validate_json(path.read_bytes())
    checks = []
    requirements = [
        ("Finance app requires phishing-resistant MFA", FINANCE, "phishing_resistant_mfa",
         "Require the built-in phishing-resistant MFA strength for the finance app."),
        ("Security-info registration requires MFA", REGISTRATION, "mfa",
         "Require MFA on the security-info registration user action."),
    ]
    for label, target, required, fix in requirements:
        counts = {"covered": 0, "gap": 0, "blocked": 0}
        evidence = set()
        for platform in PLATFORMS:
            matched = [p for p in snapshot.value if p.applies(target, platform)]
            evidence.update(p.id for p in matched)
            grants = [p.grantControls for p in matched]
            verdict = finite_check(grants, required)
            if z3 is not None and solver_check(z3, grants, required) != verdict:
                raise ValueError("Z3 and the finite policy model disagree")
            counts[verdict] += 1
        status = "covered"
        if counts["gap"]:
            status = "gap"
        elif counts["blocked"] == len(PLATFORMS):
            status = "blocked"
        elif counts["blocked"]:
            status = "partially_blocked"
        checks.append({"requirement": label, "status": status, "profile_counts": counts,
                       "policy_ids": sorted(evidence), "recommended_change": fix if status == "gap" else None})
    return {"snapshot": path.name, "engine": "finite model + Z3" if z3 is not None else "finite model",
            "checks": checks}


def display(reports: list[dict], as_json: bool) -> str:
    if as_json:
        return json.dumps(reports, indent=2)
    lines = []
    for report in reports:
        lines.append(f"{report['snapshot']} | {report['engine']}")
        for row in report["checks"]:
            lines.append(f"  {row['status'].upper()} | {row['requirement']}")
            if row["recommended_change"]:
                lines.append(f"    {row['recommended_change']}")
    return "\n".join(lines)
