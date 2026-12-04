"""Bounded lab coverage for exported Conditional Access policy fields."""
from itertools import product
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from .ca_audit import FIXTURES, FINANCE, REGISTRATION, Grant, Model, Platforms, Targets

RECORDS_APP = "22222222-2222-4222-8222-222222222222"
PILOT = "33333333-3333-4333-8333-333333333333"
CLIENTS = ("browser", "mobileAppsAndDesktopClients")
SYSTEMS = ("windows", "macOS", "linux")
FLAGS = ("mfa", "phishing_resistant_mfa", "compliantDevice", "bound")
REQUIREMENTS = (
    ("Finance browser access requires phishing-resistant MFA", FINANCE, "browser", "normal", "phishing_resistant_mfa",
     "Require phishing-resistant MFA for finance browser access."),
    ("Security-info registration requires MFA", REGISTRATION, "browser", "normal", "mfa",
     "Enable the MFA policy for security-info registration."),
    ("Records browser access requires MFA in both employee groups", RECORDS_APP, "browser", "normal", "mfa",
     "Cover the pilot group in the records MFA policy."),
    ("Device-code access to finance is blocked", FINANCE, CLIENTS[1], "deviceCodeFlow", "block",
     "Enable the finance device-code block policy."),
    ("Native records access requires a protected token or is blocked", RECORDS_APP, CLIENTS[1], "normal", "bound",
     "Require protected sessions on the supported profile and block unsupported native profiles."),
)


class Users(Model):
    includeUsers: list[Literal["All"]] = Field(default_factory=list)
    includeGroups: list[Literal["33333333-3333-4333-8333-333333333333"]] = Field(default_factory=list)
    excludeGroups: list[Literal["33333333-3333-4333-8333-333333333333"]] = Field(default_factory=list)


class Flow(Model):
    transferMethods: Literal["deviceCodeFlow"]


class Conditions(Model):
    users: Users
    applications: Targets
    platforms: Platforms | None = None
    clientAppTypes: list[Literal["all", "browser", "mobileAppsAndDesktopClients"]]
    authenticationFlows: Flow | None = None


class SecureSession(Model):
    isEnabled: bool


class SessionControls(Model):
    secureSignInSession: SecureSession


class CoveragePolicy(Model):
    id: str = Field(min_length=1)
    displayName: str
    state: Literal["enabled", "disabled", "enabledForReportingButNotEnforced"]
    conditions: Conditions
    grantControls: Grant | None = None
    sessionControls: SessionControls | None = None

    @model_validator(mode="after")
    def has_control(self):
        if not self.grantControls and not self.sessionControls:
            raise ValueError("A policy must specify a grant or session control")
        return self

    def applies(self, target, client, flow, platform, pilot):
        c = self.conditions
        users = c.users
        if self.state != "enabled" or (pilot and PILOT in users.excludeGroups):
            return False
        if not ("All" in users.includeUsers or (pilot and PILOT in users.includeGroups)):
            return False
        if not {"all", client}.intersection(c.clientAppTypes):
            return False
        if c.authenticationFlows and flow != c.authenticationFlows.transferMethods:
            return False
        if c.platforms and (platform in c.platforms.excludePlatforms or
                            not {platform, "all"}.intersection(c.platforms.includePlatforms)):
            return False
        scope = c.applications
        if target == REGISTRATION:
            return target in scope.includeUserActions
        return bool({"All", target}.intersection(scope.includeApplications)) and target not in scope.excludeApplications


class CoverageSnapshot(Model):
    value: list[CoveragePolicy]

    @model_validator(mode="after")
    def distinct_ids(self):
        if len({p.id for p in self.value}) != len(self.value):
            raise ValueError("Duplicate policy ID")
        return self


def permits(policies, state, every, some):
    conditions = []
    for p in policies:
        if p.grantControls:
            combine = every if p.grantControls.operator == "AND" else some
            conditions.append(combine([state[k] for k in p.grantControls.controls()]))
        if p.sessionControls and p.sessionControls.secureSignInSession.isEnabled:
            conditions.append(state["bound"])
    return every(conditions)


def coverage(path, require_z3=False):
    try:
        import z3
    except ModuleNotFoundError as exc:
        if require_z3:
            raise ValueError("The extended proof requires z3-solver.") from exc
        z3 = None
    snapshot = CoverageSnapshot.model_validate_json(path.read_bytes())
    checks = []
    for title, target, client, flow, required, fix in REQUIREMENTS:
        # The profile variable ranges over six independent platform/group combinations.
        profiles = list(product(SYSTEMS, (False, True)))
        matched = [[p for p in snapshot.value if p.applies(target, client, flow, os, pilot)]
                   for os, pilot in profiles]
        witness = None
        reachable = False
        for ix, policies in enumerate(matched):
            for flags in product((False, True), repeat=len(FLAGS)):
                state = dict(zip(FLAGS, flags, strict=True), block=False)
                if state["phishing_resistant_mfa"] and not state["mfa"]:
                    continue
                if permits(policies, state, all, any):
                    reachable = True
                    if not state[required] and witness is None:
                        witness = (ix, state)
        solver_result = None
        if z3:
            index = z3.Int("profile")
            solver = z3.Solver()
            state = {k: z3.Bool(k) for k in FLAGS}
            state["block"] = z3.BoolVal(False)
            solver.add(index >= 0, index < len(profiles),
                       z3.Implies(state["phishing_resistant_mfa"], state["mfa"]))
            for ix, policies in enumerate(matched):
                solver.add(z3.Implies(index == ix, permits(policies, state, z3.And, z3.Or)))
            solver.add(z3.Not(state[required]))
            check = solver.check()
            if check == z3.unknown or (check == z3.sat) != (witness is not None):
                raise ValueError("Z3 and finite enumeration disagree")
            solver_result = str(check)
            if check == z3.sat:
                model = solver.model()
                witness = (model.eval(index).as_long(), {k:z3.is_true(model.eval(state[k], model_completion=True)) for k in FLAGS})
        example = None
        if witness:
            ix, values = witness
            platform, pilot = profiles[ix]
            example = {"platform":platform, "group":"pilot" if pilot else "staff", "client":client, "flow":flow,
                       "controls":{k:values[k] for k in FLAGS}, "applicable_policy_ids":[p.id for p in matched[ix]]}
        status = "gap" if example else ("covered" if reachable or required == "block" else "blocked")
        checks.append({"requirement":title, "status":status, "solver":solver_result, "counterexample":example,
                       "policy_ids":sorted({p.id for policies in matched for p in policies}),
                       "recommended_change":fix if example else None})
    return {"snapshot":Path(path).name, "engine":"finite model + Z3" if z3 else "finite model", "checks":checks}


def compare(path=None, require_z3=False):
    paths = [path] if path else [FIXTURES / ("extended-" + name + ".json") for name in ("before","after")]
    return [coverage(p, require_z3) for p in paths]
