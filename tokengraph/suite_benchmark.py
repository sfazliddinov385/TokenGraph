"""Score the real detectors against mixed 30-day streams and independent evidence labels."""
from datetime import timedelta
from pathlib import Path
from random import Random

from .benchmark import DAYS, START, USERS, generate
from .detector import hunt
from .exposure import AccessToken, Call, ExposureCapture, analyze
from .hybrid import CloudObservation, DeviceObservation, HybridCapture, correlate
from .sessions import IdentityCapture, SignIn, session_pairs
from .signals import Activity, BehaviorCapture, SAMPLE, detect

ROOT = Path(__file__).parent

# Exact source IDs from the planted fixtures. Only the scorer reads these labels.
SUITE_TRUTH = {
    "B/session_split": {("SIGN-B1", "SIGN-B2")},
    "B/device_code": {("DC-1",)},
    "B/app_credential": {("KEY-1",)},
    "B/oauth_grant": {("GR-1",)},
    "C/post_revocation": {("REVOKE-C", "ISSUE-C1", "REQ-C2")},
    "C/download_burst": {("DL-1", "DL-2", "DL-3", "DL-4", "DL-5")},
    "C/first_party_refresh": {("RT-1", "DL-1", "DL-2", "DL-3", "DL-4", "DL-5")},
    "D/hybrid_device": {("WAM-D1", "CLOUD-D1")},
}
GROUP = {"device_code": "B", "app_credential": "B", "oauth_grant": "B",
         "download_burst": "C", "first_party_refresh": "C"}


def mixed_streams(seed):
    rng = Random(seed)
    identity = IdentityCapture.read(ROOT / "scenario_b.json")
    exposure = ExposureCapture.read(ROOT / "scenario_c.json")
    hybrid = HybridCapture.read(ROOT / "scenario_d.json")
    activity = BehaviorCapture.read(SAMPLE)
    for day in range(DAYS):
        for index in range(20):
            prefix = f"N-{day}-{index}"
            user = rng.choice(USERS)
            start = START + timedelta(days=day, seconds=rng.randrange(85000))
            # A common VPN path, a legitimate issued token and the same managed device.
            for number, (ip, asn) in enumerate([("192.0.2.11", 64512), ("203.0.113.11", 64513)]):
                identity.signins.append(SignIn(
                    Id=f"{prefix}-S{number}", CorrelationId=f"{prefix}-SC{number}", TimeGenerated=start+timedelta(minutes=number),
                    UserPrincipalName=user, SessionId=prefix, IPAddress=ip, AutonomousSystemNumber=asn,
                    ResultType="0", ClientAppUsed="Browser", AuthenticationProtocol="oAuth2"))
            exposure.tokens.append(AccessToken(id=prefix, issuance_event=prefix+"-ISS", account=user,
                session=prefix, audience="Microsoft Graph", issued=start, expires=start+timedelta(hours=1), mode="expiry"))
            exposure.calls.append(Call(id=prefix+"-CALL", correlation_id=prefix+"-RC", token_id=prefix,
                time=start+timedelta(minutes=3), audience="Microsoft Graph", operation="Download file", status=200))
            host = dict(account=user, device=prefix, time=start, ip="192.0.2.40", os_family="windows")
            hybrid.endpoint.append(DeviceObservation(id=prefix+"-HOST", **host))
            hybrid.cloud.append(CloudObservation(id=prefix+"-CLOUD", correlation_id=prefix+"-CC",
                token_type="primaryRefreshToken", result="success", **{**host, "ip":"203.0.113.40"}))
            common = dict(time=start, account=user, session=prefix, app="lab-office-client", success=True)
            activity.events.append(Activity(id=prefix+"-AUTH", kind=rng.choice(["device_code","refresh"]),
                asn=64512, scopes=["offline_access"], **common))
            # Repeated downloads of one object and occasional approved rotations are normal.
            for i in range(rng.randint(1, 4)):
                activity.events.append(Activity(id=f"{prefix}-DL{i}", kind="download", resource=prefix+"-FILE",
                    **{**common, "time": start+timedelta(seconds=i)}))
            if index == 0:
                event = Activity(id=prefix+"-CHANGE", kind="credential", resource=prefix+"-KEY", **common)
                activity.events.append(event)
                activity.baseline.approved_change_ids.append(event.id)
    for stream in (identity.signins, exposure.tokens, exposure.calls, hybrid.endpoint, hybrid.cloud, activity.events):
        rng.shuffle(stream)
    return identity, exposure, hybrid, activity


def score_rule(expected, observed):
    missing = expected - observed
    false = observed - expected
    return {"correct": len(expected & observed), "expected": len(expected),
            "missed_evidence": sorted(missing), "false_evidence": sorted(false)}


def benchmark_all(seed=42):
    mailbox, attacks = generate(seed)
    truth = {"A/mailbox": attacks, **SUITE_TRUTH}
    observed = {rule: set() for rule in truth}
    observed["A/mailbox"] = {(r["click_id"], r["grant_id"], r["rule_id"]) for r in hunt(mailbox)}
    identity, exposure, hybrid, activity = mixed_streams(seed)
    observed["B/session_split"].update(session_pairs(identity))
    residual = analyze(exposure)
    observed["C/post_revocation"] = {(residual["revocation_event"], a["issuance_event"], a["event_id"])
                                     for a in residual["alerts"]}
    observed["D/hybrid_device"] = {(r["endpoint_event"], r["cloud_event"]) for r in correlate(hybrid)}
    for finding in detect(activity):
        rule = finding["rule"]
        observed[f"{GROUP[rule]}/{rule}"].add(tuple(finding["evidence"]))

    counts = {"mailbox": len(mailbox.events), "signins": len(identity.signins),
              "revocation_and_resource": 1 + len(exposure.tokens) + len(exposure.calls) + len(exposure.enforcement),
              "device": len(hybrid.endpoint)+len(hybrid.cloud), "identity_activity": len(activity.events)}
    # Count unique records, including case context (e.g., denied calls) separately from alert labels.
    # All non-attack records in the generator are benign background or controls.
    attack_ids = {i for cases in truth.values() for chain in cases for i in chain}
    # Affected Exchange token and resource enforcement acknowledgement are incident context.
    context_ids = {"ISSUE-C2", "ACK-C", "REQ-C0", "REQ-C1", "CLOUD-D2"}
    benign = sum(counts.values()) - len(attack_ids | context_ids)
    details = {rule: score_rule(cases, observed[rule]) for rule, cases in truth.items()}
    tp = sum(row["correct"] for row in details.values())
    fp = sum(len(row["false_evidence"]) for row in details.values())
    expected = sum(row["expected"] for row in details.values())
    precision = tp/(tp+fp) if tp+fp else 0.0
    recall = tp/expected
    noise = 10000*fp/benign
    return {"seed": seed, "days": DAYS, "input_records": sum(counts.values()), "benign_records": benign,
            "input_by_stream": counts, "rules": details, "correct": tp, "expected": expected,
            "false_alerts": fp, "precision": precision, "recall": recall,
            "false_alerts_per_10000_benign": noise,
            "passed": benign >= 50000 and precision >= .90 and recall == 1 and noise <= 2}


def format_score(score):
    lines = [f"30-day four-scenario benchmark | seed {score['seed']} | {score['input_records']:,} records"]
    for rule, row in score["rules"].items():
        lines.append(f"{rule}: {row['correct']}/{row['expected']} expected findings; {len(row['false_evidence'])} extra")
    lines.append(f"Precision {score['precision']:.2%} | recall {score['recall']:.2%} | "
                 f"{score['false_alerts_per_10000_benign']:.2f} false alerts per 10,000 benign records")
    return "\n".join(lines)
