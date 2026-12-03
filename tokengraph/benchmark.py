"""A reproducible 30-day benchmark for the first mailbox detector."""

from datetime import UTC, datetime, timedelta
from random import Random

from .detector import hunt
from .events import Capture, Click, Grant, InboxRule


DEFAULT_SEED = 42
START = datetime(2026, 11, 1, tzinfo=UTC)
DAYS = 30
DOMAINS = ["northwind.example", "ops.northwind.example"]
USERS = tuple(f"employee{i:03}@northwind.example" for i in range(1, 201))
APPS = ("expense-import", "mail-archive", "invoice-review", "travel-desk")
Evidence = tuple[str, str, str]


def generate(seed: int) -> tuple[Capture, set[Evidence]]:
    rng = Random(seed)
    events = []
    expected = set()

    def event_id():
        return f"E{len(events) + 1:06}"

    def workflow(user, start, mode):
        session = f"S-{rng.getrandbits(64):016x}"
        grant_delay = rng.randint(1, 9)
        rule_delay = grant_delay + rng.randint(1, 19)
        if mode == "late":
            rule_delay = 35
        click = Click(kind="click", event_id=event_id(), user=user, time=start,
                      verdict="benign" if mode == "benign_click" else "phishing")
        events.append(click)
        grant = Grant(kind="grant", event_id=event_id(), user=user,
                      time=start + timedelta(minutes=grant_delay), session_id=session,
                      app_id=rng.choice(APPS),
                      scopes=["User.Read"] if mode == "low_scope" else ["Mail.ReadWrite"])
        events.append(grant)
        destination = rng.choice(("accounts@partner.example", "orders@supplier.example"))
        if mode == "internal":
            destination = "dispatch@ops.northwind.example"
        elif mode == "sort":
            destination = None
        rule = InboxRule(kind="inbox_rule", event_id=event_id(), user=user,
                         time=start + timedelta(minutes=rule_delay),
                         session_id=session + "-other" if mode == "other_session" else session,
                         forward_to=destination)
        events.append(rule)
        return click.event_id, grant.event_id, rule.event_id

    controls = ("benign_click", "low_scope", "internal", "sort", "other_session", "late")
    for day in range(DAYS):
        midnight = START + timedelta(days=day)
        for _ in range(1680):
            events.append(Click(kind="click", event_id=event_id(), user=rng.choice(USERS),
                                time=midnight + timedelta(seconds=rng.randrange(86400)),
                                verdict=rng.choice(("benign", "benign", "unknown"))))
        # Distinct accounts per day's scripted workflows keep case labels unambiguous.
        users = rng.sample(USERS, len(controls) + 2)
        for hour, (user, mode) in enumerate(zip(users[:-2], controls, strict=True), start=8):
            workflow(user, midnight + timedelta(hours=hour, minutes=rng.randrange(30)), mode)
        if day % 3 == 1:
            expected.add(workflow(users[-2], midnight + timedelta(hours=15), "compromise"))
        if day == 17:
            # A benign click was misclassified upstream. An approved grant and
            # partner forward follow. The detector sees the same signal as a compromise.
            workflow(users[-1], midnight + timedelta(hours=16), "approved_work")

    rng.shuffle(events)
    return Capture(internal_domains=DOMAINS, events=events), expected


def score_findings(seed: int, total_events: int, expected: set[Evidence], findings: list[dict]) -> dict:
    observed = {(f["click_id"], f["grant_id"], f["rule_id"]) for f in findings}
    attack_ids = {event_id for chain in expected for event_id in chain}
    benign_events = total_events - len(attack_ids)
    confirmed = len(observed & expected)
    false_alerts = sorted(rule for _, _, rule in observed - expected)
    return {
        "days": DAYS,
        "seed": seed,
        "total_events": total_events,
        "benign_events": benign_events,
        "planted_incidents": len(expected),
        "confirmed_findings": confirmed,
        "false_alert_rule_ids": false_alerts,
        "missed_rule_ids": sorted(rule for _, _, rule in expected - observed),
        "precision": confirmed / len(observed) if observed else None,
        "recall": confirmed / len(expected) if expected else None,
        "false_alerts_per_10000_benign_events": 10000 * len(false_alerts) / benign_events if benign_events else None,
    }


def benchmark(seed: int) -> dict:
    capture, expected = generate(seed)
    score = score_findings(seed, len(capture.events), expected, hunt(capture))
    # Each generated workflow ends with one rule. A bad evidence match on a planted
    # attack is scored separately from a benign workflow that raised an alert.
    workflow_ids = {event.event_id for event in capture.events if isinstance(event, InboxRule)}
    benign_workflows = workflow_ids - {rule_id for _, _, rule_id in expected}
    false_workflows = benign_workflows.intersection(score["false_alert_rule_ids"])
    score["near_miss_chains"] = len(benign_workflows)
    score["false_alerted_near_miss_chains"] = len(false_workflows)
    return score
