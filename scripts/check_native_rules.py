"""Validate the native rule metadata and export the checked queries for the Kusto parser."""
import json
import re
import sys
from pathlib import Path
from uuid import UUID

import yaml

ROOT = Path(__file__).resolve().parents[1]


def collect():
    schemas = json.loads((ROOT / "tests/native/schema.json").read_bytes())
    queries = {}
    ids = set()
    for path in sorted((ROOT / "detections").glob("*/rule.yaml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        name = path.parent.name
        rule_id = UUID(rule["id"])
        if rule_id in ids or not re.fullmatch(r"\d+\.\d+\.\d+", rule["version"]):
            raise ValueError(f"{name}: duplicate ID or invalid version")
        ids.add(rule_id)
        if rule["kind"] != "Scheduled" or not rule["entityMappings"] or not rule["customDetails"].get("SourceRecord"):
            raise ValueError(f"{name}: missing scheduled-rule or evidence metadata")
        if not rule["relevantTechniques"] or any(not re.fullmatch(r"T\d{4}(?:\.\d{3})?", t)
                                                 for t in rule["relevantTechniques"]):
            raise ValueError(f"{name}: invalid ATT&CK techniques")
        case = json.loads((ROOT / "tests/native" / f"{name}.json").read_bytes())
        inputs = {t for connector in rule["requiredDataConnectors"] for t in connector["dataTypes"]}
        if inputs != set(case["tables"]) or not inputs.issubset(schemas):
            raise ValueError(f"{name}: fixture and connector table lists disagree")
        if not (path.parent / "README.md").is_file() or not case["expected"]:
            raise ValueError(f"{name}: missing runbook or positive case")
        queries[name] = rule["query"]
    if set(queries) != set(json.loads((ROOT / "tests/native/coverage-gaps.json").read_bytes())):
        raise ValueError("Rules and coverage-gap entries disagree")
    for filename in ("ingestion-delay", "mailbox-observation-days"):
        queries[filename] = (ROOT / "docs/queries" / f"{filename}.kql").read_text(encoding="utf-8")
    return {"schemas": schemas, "queries": queries}


if __name__ == "__main__":
    json.dump(collect(), sys.stdout)
