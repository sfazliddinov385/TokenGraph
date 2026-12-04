"""Build and verify a single synthetic B/C/D replay in the TokenGraph lab."""

import argparse
import json
import re
import subprocess
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tokengraph"
TABLE = "TokenGraphReplay_CL"
RUN = "tokengraph-v3-bcd-01"


def read(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def iso(t):
    return t.isoformat(timespec="seconds").replace("+00:00", "Z")


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def canonical_payload(value):
    if isinstance(value, dict):
        return {key: canonical_payload(item) for key, item in value.items()}
    if isinstance(value, list):
        return [canonical_payload(item) for item in value]
    if isinstance(value, str):
        return re.sub(
            r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.0{1,7}Z$", r"\1Z", value
        )
    return value


def records(anchor):
    rows = []

    def add(scenario, source, event_id, payload, when=None):
        rows.append(
            dict(
                Scenario=scenario,
                SourceTable=source,
                EventId=event_id,
                Payload=payload,
                Original=timestamp(when) if when else None,
            )
        )

    b, c, d = (read("fixtures/scenario_" + x + ".json") for x in "bcd")
    for e in b["signins"]:
        add("B", "signins", e["Id"], e, e["TimeGenerated"])
    for e in b["changes"]:
        add("B", "changes", e["id"], e, e["time"])
    for e in b["app_snapshots"]:
        add("B", "app_snapshots", e["id"], e)
    add(
        "B",
        "settings",
        "B-SETTINGS",
        {k: b[k] for k in ("trusted_asns", "account_tiers")},
    )
    e = c["revocation"]
    add("C", "revocation", e["id"], e, e["time"])
    for e in c["tokens"]:
        add("C", "tokens", e["issuance_event"], e, e["issued"])
    for key in ("enforcement", "calls"):
        for e in c[key]:
            add("C", key, e["id"], e, e["time"])
    for key, items in read("fixtures/delegation_c.json").items():
        for e in items:
            add("C", key, e["id"], e, e.get("time"))
    for key in ("endpoint", "cloud"):
        for e in d[key]:
            add("D", key, e["id"], e, e["time"])
    add("D", "settings", "D-SETTINGS", {"managed_networks": d["managed_networks"]})
    for stage in ("before", "after"):
        add("D", "policies", stage, read("ca_examples/" + stage + ".json"))
    latest = {
        s: max(r["Original"] for r in rows if r["Scenario"] == s and r["Original"])
        for s in "BCD"
    }
    for row in rows:
        original = row.pop("Original")
        offset = original - latest[row["Scenario"]] if original else timedelta()
        row.update(RunId=RUN, TimeGenerated=iso(anchor + offset))
    return rows


# Only these projections adapt the stored synthetic records to the input tables.
# The three detector bodies below come directly from the project KQL files.
VIEWS = {
    "SigninLogs": (
        "B",
        "signins",
        "TimeGenerated,Id=EventId,CorrelationId=tostring(Payload.CorrelationId),UserPrincipalName=tostring(Payload.UserPrincipalName),SessionId=tostring(Payload.SessionId),IPAddress=tostring(Payload.IPAddress),AutonomousSystemNumber=tolong(Payload.AutonomousSystemNumber),ResultType=tostring(Payload.ResultType),ClientAppUsed=tostring(Payload.ClientAppUsed)",
    ),
    "TokenGraphRevocations_CL": (
        "C",
        "revocation",
        "TimeGenerated,EventId,Account=tostring(Payload.account),SessionId=tostring(Payload.session)",
    ),
    "TokenGraphTokenIssuance_CL": (
        "C",
        "tokens",
        "TimeGenerated,EventId,Account=tostring(Payload.account),SessionId=tostring(Payload.session),TokenId=tostring(Payload.id),Audience=tostring(Payload.audience)",
    ),
    "TokenGraphResourceActivity_CL": (
        "C",
        "calls",
        "TimeGenerated,EventId,TokenId=tostring(Payload.token_id),CorrelationId=tostring(Payload.correlation_id),Audience=tostring(Payload.audience),Operation=tostring(Payload.operation),StatusCode=toint(Payload.status)",
    ),
    "TokenGraphWam_CL": (
        "D",
        "endpoint",
        "TimeGenerated,EventId,Account=tostring(Payload.account),DeviceId=tostring(Payload.device),IPAddress=tostring(Payload.ip),OSFamily=tostring(Payload.os_family)",
    ),
    "AADNonInteractiveUserSignInLogs": (
        "D",
        "cloud",
        "TimeGenerated,Id=EventId,UserPrincipalName=tostring(Payload.account),CorrelationId=tostring(Payload.correlation_id),IPAddress=tostring(Payload.ip),ResultType=tostring(Payload.result),IncomingTokenType=tostring(Payload.token_type),DeviceDetail=bag_pack('deviceId',tostring(Payload.device),'operatingSystem',tostring(Payload.os_family))",
    ),
}
CASES = {
    "B": (
        "session_split.kql",
        "Account=account,Entity=SessionId,Evidence1=id,Evidence2=id2,Correlation=correlation2,Detail=CorrelationId,Seconds=tolong((ts2-ts)/1s)",
    ),
    "C": (
        "post_revocation_activity.kql",
        "Account,Entity=SessionId,Evidence1=RevocationId,Evidence2=ActivityId,Correlation=CorrelationId,Detail=strcat(IssuanceId,' / ',Operation),Seconds=tolong(DelaySeconds)",
    ),
    "D": (
        "hybrid_device_correlation.kql",
        "Account,Entity=Device,Evidence1=HostEvent,Evidence2=CloudEvent,Correlation=CorrelationId,Detail=OS,Seconds=tolong((CloudTime-HostTime)/1s)",
    ),
}
EXPECTED = [
    [
        "B",
        "alex@northwind.example",
        "S-B",
        "SIGN-B1",
        "SIGN-B2",
        "CORR-B2",
        "CORR-B1",
        240,
    ],
    [
        "C",
        "alex@northwind.example",
        "SESSION-C",
        "REVOKE-C",
        "REQ-C2",
        "CORR-C2",
        "ISSUE-C1 / Download file",
        1080,
    ],
    [
        "D",
        "alex@northwind.example",
        "dev-fin-04",
        "WAM-D1",
        "CLOUD-D1",
        "CORR-D1",
        "linux",
        180,
    ],
]


def detection_query(source):
    lines = ["let replay = " + source + ";"]
    for table, (scenario, section, fields) in VIEWS.items():
        lines.append(
            f"let {table} = replay | where Scenario == '{scenario}' and SourceTable == '{section}' | project {fields};"
        )
    for case, (filename, fields) in CASES.items():
        body = (DATA / "queries" / filename).read_text(encoding="utf-8").strip()
        prefix, separator, result = body.rpartition(";\n")
        if not separator:
            raise ValueError("Could not separate query declarations in " + filename)
        lines.extend(
            [
                prefix + ";",
                f"let result{case} = ({result}) | project Scenario='{case}',{fields};",
            ]
        )
    return "\n".join(
        lines + ["union resultB, resultC, resultD | order by Scenario asc"]
    )


SOURCE = f"{TABLE} | where RunId == '{RUN}'"


def inline(rows):
    literals = []
    for r in rows:
        fields = [f"datetime({r['TimeGenerated']})"] + [
            json.dumps(r[k]) for k in ("Scenario", "SourceTable", "EventId")
        ]
        fields.append(
            "dynamic(" + json.dumps(r["Payload"], separators=(",", ":")) + ")"
        )
        literals.append(",".join(fields))
    return (
        "datatable(TimeGenerated:datetime,Scenario:string,SourceTable:string,EventId:string,Payload:dynamic)[\n"
        + ",\n".join(literals)
        + "\n]"
    )


def az(args):
    cli = shutil.which("az")
    if cli is None:
        raise SystemExit("Install Azure CLI or run in Azure Cloud Shell.")
    result = subprocess.run(
        [cli, *args, "--only-show-errors", "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout) if result.stdout.strip() else None


def api(method, url, audience, body=None):
    args = ["rest", "-m", method, "-u", url, "--resource", audience]
    if body is not None:
        args += [
            "--headers",
            "Content-Type=application/json",
            "--body",
            json.dumps(body, separators=(",", ":")),
        ]
    return az(args)


def query(wid, kql):
    result = api(
        "post",
        f"https://api.loganalytics.azure.com/v1/workspaces/{wid}/query",
        "https://api.loganalytics.io",
        {"query": kql},
    )
    if result.get("error") or len(result.get("tables", [])) != 1:
        raise RuntimeError(
            "Log Analytics returned a partial or invalid result: "
            + str(result.get("error"))
        )
    return result["tables"][0]["rows"]


def verify_detections(wid, source, anchor=None):
    kql = detection_query(source)
    if anchor is not None:
        kql = f"set query_now = datetime({iso(anchor)});\n" + kql
    found = query(wid, kql)
    if found != EXPECTED:
        raise ValueError("Unexpected findings: " + json.dumps(found))
    print("Findings verified:", json.dumps(found), flush=True)


def run(args):
    action = args.action
    batchfile = Path("bcd-sent-records.json")
    anchor = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=2)
    rows = records(anchor)
    if action == "build":
        print(json.dumps(rows))
        return
    if action == "kql":
        print(detection_query(SOURCE))
        return
    if not args.group or not args.workspace or (action == "send" and not args.dcr):
        raise SystemExit("Supply --group and --workspace. Upload also requires --dcr.")
    ws = az(
        [
            "monitor",
            "log-analytics",
            "workspace",
            "show",
            "-g",
            args.group,
            "-n",
            args.workspace,
        ]
    )
    wid = ws["customerId"]
    if action == "inline":
        verify_detections(wid, inline(rows))
        return
    existing = query(
        wid, SOURCE + " | project Scenario,SourceTable,EventId,TimeGenerated,Payload"
    )
    print("Searchable replay records:", len(existing), flush=True)
    if action == "send":
        if existing:
            raise ValueError("Replay data already exists. Use verify.")
        receipt = Path("bcd-upload-status.txt")
        if receipt.exists():
            raise ValueError(
                "An upload was already attempted in this directory. Use verify."
            )
        rule_id = (
            ws["id"].split("/providers/")[0]
            + "/providers/Microsoft.Insights/dataCollectionRules/"
            + args.dcr
        )
        props = az(
            ["resource", "show", "--ids", rule_id, "--api-version", "2023-03-11"]
        )["properties"]
        aliases = {
            dest["name"]: dest["workspaceResourceId"].lower()
            for dest in props["destinations"].get("logAnalytics", [])
        }
        stream = f"Custom-{TABLE}"
        routes = [flow for flow in props["dataFlows"] if stream in flow["streams"]]
        if not routes or any(
            flow.get("outputStream", stream) != stream for flow in routes
        ):
            raise ValueError("The selected DCR has no matching replay table route")
        targets = {
            aliases.get(name) for flow in routes for name in flow["destinations"]
        }
        if targets != {ws["id"].lower()}:
            raise ValueError("Replay stream must route only to the selected workspace")
        route = props["endpoints"]["logsIngestion"].rstrip("/")
        if not route.startswith("https://") or not route.endswith(
            ".ingest.monitor.azure.com"
        ):
            raise ValueError("Unexpected ingestion endpoint")
        url = f"{route}/dataCollectionRules/{props['immutableId']}/streams/Custom-{TABLE}?api-version=2023-01-01"
        with receipt.open("x", encoding="utf-8") as status:
            status.write("attempted")
        batchfile.write_text(json.dumps(rows), encoding="utf-8")
        try:
            api("post", url, "https://monitor.azure.com", rows)
        except subprocess.CalledProcessError as exc:
            if (
                "Forbidden" in exc.stderr
                and "does not have access to ingest data" in exc.stderr
            ):
                receipt.write_text("forbidden")
            raise
        receipt.write_text("accepted")
        print("Accepted one batch of", len(rows), "records.", flush=True)
        return
    if len(existing) != len(rows):
        raise ValueError(f"Expected {len(rows)} records, found {len(existing)}")
    actual = {
        (s, src, eid): (timestamp(t), json.loads(p) if isinstance(p, str) else p)
        for s, src, eid, t, p in existing
    }
    if len(actual) != len(rows):
        raise ValueError("Duplicate event keys in stored replay")
    # Derive the original batch anchor from a stored event for verification after reconnects.
    key = ("B", "changes", "AUD-V1")
    reference = records(actual[key][0])
    for r in reference:
        k = (r["Scenario"], r["SourceTable"], r["EventId"])
        stored_time, payload = actual[k]
        if stored_time != timestamp(r["TimeGenerated"]) or canonical_payload(
            payload
        ) != canonical_payload(r["Payload"]):
            raise ValueError("Stored fields or timing differ for " + str(k))
    print("All source payloads and relative event times matched.", flush=True)
    verify_detections(wid, SOURCE, actual[key][0])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("build", "kql", "inline", "send", "verify"))
    parser.add_argument("--group")
    parser.add_argument("--workspace")
    parser.add_argument(
        "--dcr", help="Existing data collection rule for the synthetic replay table"
    )
    try:
        run(parser.parse_args())
    except subprocess.CalledProcessError as exc:
        sys.exit("Azure CLI request failed: " + (exc.stderr or "").strip()[:900])
