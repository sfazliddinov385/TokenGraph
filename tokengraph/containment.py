"""Simulate loss of access for an incident and for the app's normal users."""

import networkx as nx

from .response_policy import evaluate, resolve_opa
from .sessions import IdentityCapture, investigate


ROOT = ("suspect access",)
DATA = ("tenant data",)
OPERATIONS = {"device": "remove_device", "mfa": "remove_mfa", "app_secret": "remove_app_secret"}


def measure(graph: nx.DiGraph, apps: dict) -> dict:
    surviving = [list(node) for node in sorted(graph.successors(ROOT)) if nx.has_path(graph, node, DATA)]
    retained = {}
    for name, snapshot in apps.items():
        if snapshot is None or snapshot.credential_users is None:
            retained[name] = None
            continue
        retained[name] = sum(
            users for key, users in snapshot.credential_users.items() if users
            and nx.has_path(graph, ("legitimate users", name, key), DATA)
        )
    return {"remaining_entry_points": surviving, "app_users_with_access": retained}


def simulate(capture: IdentityCapture, case: dict, opa: str | None) -> dict:
    graph = nx.DiGraph()
    user, session = case["user"], case["session"]
    session_node = ("session", user, session)
    graph.add_edges_from([(ROOT, session_node), (session_node, DATA)])
    # Key by scoped identity, so a replayed audit record cannot remove a second object.
    actions = {session_node: ("revoke_session", case["signin_ids"][-1])}
    snapshots = {s.app: s for s in capture.app_snapshots}
    apps = {}
    confirmations = {}
    for change in case["changes"]:
        kind, resource, app = change["kind"], change["resource"], change["app"]
        node = (kind, app if app else user, resource)
        actions.setdefault(node, (OPERATIONS[kind], change["id"]))
        if change.get("confirmation_record"):
            actions[node] = (OPERATIONS[kind], change["id"])
            confirmations[node] = change["confirmation_record"]
        graph.add_edge(ROOT, node)
        if app:
            apps[app] = snapshots.get(app)
            graph.add_edge(node, ("app", app))
            graph.add_edge(("app", app), DATA)
        else:
            graph.add_edge(node, DATA)
    for app, snapshot in apps.items():
        if snapshot and snapshot.credential_users is not None:
            for key, users in snapshot.credential_users.items():
                if users:
                    credential = ("app_secret", app, key)
                    graph.add_edge(("legitimate users", app, key), credential)
                    graph.add_edge(credential, ("app", app))

    session_only = graph.copy()
    session_only.remove_node(session_node)
    targeted = graph.copy()
    proposed = []
    for node, (operation, evidence) in sorted(actions.items(), key=lambda item: item[0] == session_node):
        confidence = "confirmed" if node in confirmations else "correlated"
        context = {"action": operation, "evidence": "matched", "confidence": confidence,
                   "account_tier": capture.account_tiers.get(user, "unknown"),
                   "app_tier": "unknown", "key_usage": "unknown"}
        snapshot = apps.get(node[1]) if operation == "remove_app_secret" else None
        if snapshot:
            if snapshot.active_users == 1:
                context["app_tier"] = "single"
            elif snapshot.active_users > 1:
                context["app_tier"] = "shared"
            key = node[2]
            if (snapshot.key_signins or {}).get(key, 0) or (snapshot.credential_users or {}).get(key, 0):
                context["key_usage"] = "in_use"
            elif key in snapshot.owner_verified_unused_keys and (snapshot.key_signins or {}).get(key) == 0:
                context["key_usage"] = "unused"
        verdict = evaluate(context, opa)
        if verdict in {"allow", "review"}:
            # This copy projects the outcome if an analyst approves every review item.
            targeted.remove_node(node)
        proposed.append({"operation": operation, "type": node[0], "owner": node[1],
                         "target": node[2], "source_event_id": evidence, "decision": verdict,
                         "confidence": confidence, "confirmation_record": confirmations.get(node)})
    forbidden = {name: evaluate({"action": name, "evidence": "matched"}, opa)
                 for name in ("delete_app", "lock_account")}
    return {"account": user, "session": session, "mode": "dry_run",
            "policy_engine": "local + OPA" if opa else "local",
            "actions": proposed, "broad_actions": forbidden,
            "before": measure(graph, apps), "session_only": measure(session_only, apps),
            "after_reviewed_cleanup": measure(targeted, apps),
            "app_snapshots": {app: snap.id if snap else None for app, snap in apps.items()}}


def run(capture: IdentityCapture, require_opa: bool = False) -> list[dict]:
    opa = resolve_opa()
    if require_opa and not opa:
        raise ValueError("OPA executable missing. Place it in the virtual environment's Scripts folder or on PATH.")
    return [simulate(capture, case, opa) for case in investigate(capture)]


def summary(cases: list[dict]) -> str:
    lines = [f"Simulated containment cases: {len(cases)}"]
    for case in cases:
        result = case["after_reviewed_cleanup"]
        lines.extend(["", f"{case['account']} | Session {case['session']}",
                      f"Entry points before cleanup: {len(case['before']['remaining_entry_points'])}",
                      f"After session revocation alone: {len(case['session_only']['remaining_entry_points'])}",
                      f"After the proposed actions receive approval: {len(result['remaining_entry_points'])}"])
        for a in case["actions"]:
            lines.append(f"  {a['decision']} | {a['operation']} | {a['owner']} / {a['target']} [{a['source_event_id']}]")
        for app, count in result["app_users_with_access"].items():
            before = case["before"]["app_users_with_access"][app]
            retained = f"{count}/{before}" if count is not None else "unknown"
            lines.append(f"Modeled users retaining access to {app}: {retained}")
        lines.extend([f"Delete app: {case['broad_actions']['delete_app']} | Lock account: {case['broad_actions']['lock_account']}",
                      f"Policy engine: {case['policy_engine']}"])
    return "\n".join(lines)
