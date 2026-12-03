"""Execute the four checked-in synthetic cases on Microsoft's public Log Analytics demo workspace."""
import json
import sys
import time
from datetime import datetime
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
    for table, rows in case["tables"].items():
        fields = schemas[table] | {"FixtureArrival": "datetime"}
        columns = ", ".join(f"{key}:{typ}" for key, typ in fields.items())
        values = []
        for row in rows:
            row = {"FixtureArrival": row["TimeGenerated"]} | row
            if extra := row.keys() - fields.keys():
                raise ValueError(f"Unexpected {table} fields: {extra}")
            values.append(", ".join(literal(row.get(key), typ) for key, typ in fields.items()))
        declarations.append(f"let {table} = datatable({columns})[\n" + ",\n".join(values) + "\n];")
    return "\n".join([*declarations, query])


def execute(query):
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
    return [dict(zip([c["name"] for c in table["columns"]], row, strict=True)) for row in table["rows"]]


def main():
    schemas = json.loads((HERE / "schema.json").read_bytes())
    for name in CASES:
        rule = yaml.safe_load((ROOT / "detections" / name / "rule.yaml").read_text(encoding="utf-8"))
        case = json.loads((HERE / f"{name}.json").read_bytes())
        key = rule["customDetails"]["SourceRecord"]
        for hour, expected in [(11, case["expected"]), (12, {})]:
            rows = execute(fixture_query(rule, case, schemas, f"2026-01-15T{hour}:00:00Z"))
            actual = sorted((row[key], [row[k] for k in case["evidence"]]) for row in rows)
            if actual != sorted(expected.items()):
                sys.exit(f"{name} at {hour}: expected {expected}, received {actual}")
            print(f"{name} at {hour}: {len(rows)} matched; evidence IDs verified", flush=True)


if __name__ == "__main__":
    main()
