"""Verify a targeted credential removal in one Microsoft Entra directory audit event."""

import json
import re
from uuid import UUID


def _identifier(value):
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except ValueError:
        return None


def _inventory(value):
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, list):
        raise ValueError("KeyDescription needs an explicit inventory before and after the change.")
    inventory = {}
    for entry in value:
        if not isinstance(entry, str):
            raise ValueError("Expected a text entry in KeyDescription.")
        match = re.fullmatch(
            r"\[KeyIdentifier=([^,\]]+),KeyType=[^,\]]+,KeyUsage=[^,\]]+(?:,DisplayName=(.*))?\]",
            entry,
        )
        key = _identifier(match[1]) if match else None
        if not key or key in inventory:
            raise ValueError("Unreadable or duplicate key identifier in KeyDescription.")
        inventory[key] = match[2] or ""
    return inventory


def _select_change(document, app, event_id):
    events = document.get("value", [document]) if isinstance(document, dict) else document
    if not isinstance(events, list) or any(not isinstance(event, dict) for event in events):
        raise ValueError("Expected a directory audit record, a list, or a Graph value array.")
    matches = []
    for event in events:
        if event_id is not None and event.get("id") != event_id:
            continue
        if event.get("category") != "ApplicationManagement" or event.get("result") != "success":
            continue
        targets = event.get("targetResources")
        if not isinstance(targets, list):
            raise ValueError("Expected targetResources in the application audit record.")
        for target in targets:
            if not isinstance(target, dict):
                raise ValueError("Invalid audit target.")
            if target.get("type") != "Application" or _identifier(target.get("id")) != app:
                continue
            properties = target.get("modifiedProperties")
            if not isinstance(properties, list) or any(not isinstance(p, dict) for p in properties):
                raise ValueError("Expected modifiedProperties for the selected application.")
            for prop in properties:
                if prop.get("displayName") == "KeyDescription":
                    matches.append((event, prop))
    if len(matches) != 1:
        raise ValueError(f"Found {len(matches)} matching credential changes. Supply one event or select it with --event-id.")
    return matches[0]


def verify_cleanup(document, app, removed, retained, event_id=None):
    app, removed, retained = map(_identifier, (app, removed, retained))
    if None in (app, removed, retained) or removed == retained:
        raise ValueError("Supply the application object ID and two distinct credential key IDs (UUIDs).")
    event, change = _select_change(document, app, event_id)
    before = _inventory(change.get("oldValue"))
    after = _inventory(change.get("newValue"))
    lost = before.keys() - after.keys()
    gained = after.keys() - before.keys()
    kept = retained in before and retained in after
    return {
        "verified": lost == {removed} and not gained and kept,
        "application_object_id": app,
        "event_time": event.get("activityDateTime"),
        "before_count": len(before),
        "after_count": len(after),
        "removed": [{"id": key, "name": before[key]} for key in sorted(lost)],
        "added": [{"id": key, "name": after[key]} for key in sorted(gained)],
        "retained_key_present_in_both": kept,
    }


def describe(result):
    verdict = "Verified" if result["verified"] else "Unverified"

    def names(keys):
        return ", ".join(f"{ascii(item['name'])} ({item['id']})" for item in keys) or "none"

    return "\n".join([
        f"{verdict} | Targeted credential removal",
        f"Key IDs before: {result['before_count']} | after: {result['after_count']}",
        f"Removed: {names(result['removed'])}",
        f"Added: {names(result['added'])}",
        "Retained key present before and after: " + ("yes" if result["retained_key_present_in_both"] else "no"),
    ])
