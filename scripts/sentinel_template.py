"""Render the checked-in Sentinel scheduled rules as an Azure resource-group template."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
from uuid import UUID

import yaml


ROOT = Path(__file__).resolve().parents[1]
SETTINGS = {"acceptedDomains", "managedRanges", "trustedAsns", "approvedApps"}


def validated_settings(settings):
    if settings.keys() != SETTINGS or any(not isinstance(v, list) for v in settings.values()):
        raise ValueError("Supply arrays for acceptedDomains, managedRanges, trustedAsns, and approvedApps.")
    domains = sorted({str(v).lower() for v in settings["acceptedDomains"]})
    if not domains or any(not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z0-9-]+", v) for v in domains):
        raise ValueError("Supply your mailbox domains without @ or wildcards.")
    ranges = [str(ipaddress.IPv4Network(v)) for v in settings["managedRanges"]]
    if not ranges or not settings["trustedAsns"]:
        raise ValueError("Supply the tenant's reviewed IPv4 ranges and network numbers.")
    if any(type(v) is not int or not 1 <= v <= 4294967295 for v in settings["trustedAsns"]):
        raise ValueError("Network numbers must be positive 32-bit integers.")
    return dict(acceptedDomains=domains, managedRanges=ranges, trustedAsns=settings["trustedAsns"],
                approvedApps=[str(UUID(v)) for v in settings["approvedApps"]])


def duration(value):
    amount, unit = re.fullmatch(r"(\d+)([dh])", value).groups()
    return f"P{amount}D" if unit == "d" else f"PT{amount}H"


def template(settings):
    settings = validated_settings(settings)
    resources = []
    applied = dict.fromkeys(settings, 0)
    for path in sorted((ROOT / "detections").glob("*/rule.yaml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        query = rule["query"]
        for key, value in settings.items():
            placeholder = f"let {key} = dynamic([]);"
            applied[key] += query.count(placeholder)
            query = query.replace(placeholder, f"let {key} = dynamic({json.dumps(value)});")
        properties = {k: rule[k] for k in ("description", "severity", "tactics", "entityMappings",
                                             "customDetails", "eventGroupingSettings", "triggerThreshold")}
        techniques = rule["relevantTechniques"]
        properties.update(displayName=rule["name"], enabled=False, query=query,
                          queryFrequency=duration(rule["queryFrequency"]), queryPeriod=duration(rule["queryPeriod"]),
                          triggerOperator={"gt": "GreaterThan"}[rule["triggerOperator"]],
                          techniques=sorted({t.split(".")[0] for t in techniques}),
                          suppressionEnabled=False, suppressionDuration="PT1H")
        rule_id = str(UUID(rule["id"]))
        resources.append({"type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                          "apiVersion": "2024-03-01", "kind": "Scheduled",
                          "name": f"[concat(parameters('workspace'), '/Microsoft.SecurityInsights/{rule_id}')]",
                          "properties": properties})
    # A reworded placeholder would otherwise ship a rule with an empty tenant list. The device rule
    # then never matches and the mailbox rule stops checking forwarding, with no error anywhere.
    unused = sorted(key for key, count in applied.items() if count != 1)
    if unused:
        raise ValueError(f"Each setting must replace exactly one placeholder. Check: {', '.join(unused)}")
    return {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "contentVersion": "1.0.0.0", "parameters": {"workspace": {"type": "string"}}, "resources": resources}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("settings", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = template(json.loads(args.settings.read_bytes()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
