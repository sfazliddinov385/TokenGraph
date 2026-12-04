"""Execute the native fixtures on hosted Log Analytics or the local Kusto emulator."""
import argparse
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import yaml


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CASES = ("consent-mail-rule", "session-split", "post-revocation", "device-token")
ENDPOINT = "https://api.loganalytics.azure.com/v1/workspaces/DEMO_WORKSPACE/query"


def literal(value, column_type):
    if column_type == "string":
        return json.dumps(value or "")
    if value is None:
        return f"{column_type}(null)"
    if column_type == "datetime":
        return f"datetime({datetime.fromisoformat(value).isoformat()})"
    if column_type == "dynamic":
        return f"dynamic({json.dumps(value)})"
    if column_type == "int":
        return str(int(value))
    raise ValueError(f"Unknown fixture type {column_type}")


def fixture_query(rule, case, schemas, end):
    # Arrival time is explicit so the exact same fixture tests adjacent hourly schedules.
    query = rule["query"].replace("bin(now(), 1h)", f"datetime({end})").replace("ingestion_time()", "FixtureArrival")
    for name, value in case["settings"].items():
        default = f"let {name} = dynamic([]);"
        if query.count(default) != 1:
            raise ValueError(f"Unknown fixture setting {name}")
        query = query.replace(default, f"let {name} = dynamic({json.dumps(value)});")
    declarations = []
    cutoff = datetime.fromisoformat(end)
    for table, rows in case["tables"].items():
        fields = schemas[table] | {"FixtureArrival": "datetime"}
        columns = ", ".join(f"{key}:{typ}" for key, typ in fields.items())
        values = []
        for row in rows:
            row = {"FixtureArrival": row["TimeGenerated"]} | row
            if extra := row.keys() - fields.keys():
                raise ValueError(f"Unexpected {table} fields: {extra}")
            if datetime.fromisoformat(row["FixtureArrival"]) >= cutoff:
                continue
            values.append(", ".join(literal(row.get(key), typ) for key, typ in fields.items()))
        declarations.append(f"let {table} = datatable({columns})[\n" + ",\n".join(values) + "\n];")
    return "\n".join([*declarations, query])


def hosted_result(query):
    request = Request(ENDPOINT, data=json.dumps({"query": query}).encode(),
                      headers={"Content-Type": "application/json", "X-Api-Key": "DEMO_KEY"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=45) as response:
                result = json.load(response)
            break
        except HTTPError as exc:
            if exc.code not in (429, 502, 503, 504) or attempt == 2:
                raise ValueError(exc.read().decode()[:1800]) from exc
            time.sleep(3 * (attempt + 1))
    if result.get("error") or len(result.get("tables", [])) != 1:
        raise ValueError(f"Incomplete result: {result.get('error')}")
    table, = result["tables"]
    return [c["name"] for c in table["columns"]], table["rows"]


def emulator_result(query):
    """Use the disposable local database prepared by CI. Send only fixture queries."""
    request = Request("http://127.0.0.1:8080/v2/rest/query",
                      data=json.dumps({"db": "TokenGraphTest", "csl": query}).encode(),
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=60) as response:
        frames = json.load(response)
    if any(frame.get("HasErrors") or frame.get("Cancelled") for frame in frames):
        raise ValueError("The emulator returned an incomplete query result")
    table, = [frame for frame in frames if frame.get("TableKind") == "PrimaryResult"]
    return [c["ColumnName"] for c in table["Columns"]], table["Rows"]


def execute(query, required_columns, get_result):
    columns, rows = get_result(query)
    missing = required_columns.difference(columns)
    if missing:
        raise ValueError(f"Missing mapped output columns: {sorted(missing)}")
    return [dict(zip(columns, row, strict=True)) for row in rows]


def gap_case(case, gap, schemas):
    table, column = gap["table"], gap["column"]
    original = case["tables"][table]
    if column not in schemas[table] or not original or all(row.get(column) == gap["value"] for row in original):
        raise ValueError(f"Gap fixture must change a known input: {table}.{column}")
    return case | {"tables": case["tables"] | {table: [row | {column: gap["value"]} for row in original]}}


def check_replay(get_result):
    # Use the checked-in fixture builder and the same query adapters as the stored replay.
    from scripts import azure_replay

    records = azure_replay.records(datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=2))
    if len(records) != 32:
        raise ValueError("Expected 32 replay records across B, C and D")
    source = azure_replay.inline(records)
    _, rows = get_result(azure_replay.detection_query(source))
    if rows != azure_replay.EXPECTED:
        raise ValueError(f"Unexpected B/C/D replay findings: {rows}")
    screenshot = (ROOT / "docs/queries/session-changes-replay.kql").read_text(encoding="utf-8")
    query = f'let TokenGraphReplay_CL = {source} | extend RunId="{azure_replay.RUN}";\n' + screenshot
    _, rows = get_result(query)
    expected = [["S-B", "SIGN-B1 / SIGN-B2 (4 min)", action, target, record]
                for action, target, record in [("device", "DEVICE-B", "AUD-B1"), ("mfa", "FACTOR-B", "AUD-B2"),
                                               ("app_secret", "KEY-B", "AUD-B3")]]
    if rows != expected:
        raise ValueError(f"Screenshot 04 evidence differs: {rows}")
    print("B/C/D replay and screenshot 04: all source IDs matched", flush=True)


def main():
    sys.path.insert(0, str(ROOT))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emulator", action="store_true", help="Use the local TokenGraphTest database.")
    get_result = emulator_result if parser.parse_args().emulator else hosted_result
    schemas = json.loads((HERE / "schema.json").read_bytes())
    gaps = json.loads((HERE / "coverage-gaps.json").read_bytes())
    if set(gaps) != set(CASES):
        sys.exit("Each native rule needs one documented coverage gap.")
    for name in CASES:
        rule = yaml.safe_load((ROOT / "detections" / name / "rule.yaml").read_text(encoding="utf-8"))
        case = json.loads((HERE / f"{name}.json").read_bytes())
        key = rule["customDetails"]["SourceRecord"]
        required = {"TimeGenerated", *rule["customDetails"].values(), *case["evidence"]}
        required.update(field["columnName"] for entity in rule["entityMappings"] for field in entity["fieldMappings"])
        checks = [("baseline", "2026-01-15T11:00:00Z", case, case["expected"]),
                  ("next hour", "2026-01-15T12:00:00Z", case, {}),
                  ("documented gap", "2026-01-15T11:00:00Z", gap_case(case, gaps[name], schemas), {})]
        checks.extend(("delayed input", window["end"], case, window["expected"]) for window in case["checks"])
        for label, end, inputs, expected in checks:
            rows = execute(fixture_query(rule, inputs, schemas, end), required, get_result)
            for row in rows:
                for column in case.get("setEvidence", []):
                    value = row[column]
                    row[column] = sorted(json.loads(value) if isinstance(value, str) else value)
            actual = sorted((row[key], [row[k] for k in case["evidence"]]) for row in rows)
            if actual != sorted(expected.items()):
                sys.exit(f"{name} ({label}): expected {expected}, received {actual}")
            print(f"{name} ({label}) at {end}: {len(rows)} matched; evidence IDs verified", flush=True)

    check_replay(get_result)


if __name__ == "__main__":
    main()
