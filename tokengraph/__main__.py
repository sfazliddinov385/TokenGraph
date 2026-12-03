import argparse
import json
from pathlib import Path

from .benchmark import DEFAULT_SEED, benchmark
from .detector import hunt
from .events import Capture
from .handoff import export_cases
from .kql_sample import scenario_query


def main() -> None:
    parser = argparse.ArgumentParser(description="Trace phishing clicks to external mailbox forwarding.")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="Run the bundled synthetic case.")
    demo.add_argument("--all", action="store_true", help="Run all four local scenarios.")
    demo.add_argument("--html", type=Path, help="Export the four-scenario report to a new HTML file (requires --all).")
    demo.set_defaults(path=Path(__file__).with_name("scenario_a.json"))
    custom = commands.add_parser("hunt", help="Analyze a normalized JSON capture.")
    custom.add_argument("path", type=Path)
    report = commands.add_parser("report", help="Write evidence, a ServiceNow ticket draft, and a review plan.")
    report.add_argument("path", type=Path, nargs="?", default=Path(__file__).with_name("scenario_a.json"))
    report.add_argument("--out", type=Path, default=Path("outputs/cases"))
    commands.add_parser("kql-demo", help="Print the Sentinel query with the eight sample events embedded.")
    sessions = commands.add_parser("sessions", help="Find suspicious sessions and trace related directory changes.")
    sessions.add_argument("path", type=Path, nargs="?", default=Path(__file__).with_name("scenario_b.json"))
    contain = commands.add_parser("contain", help="Dry-run session revocation and targeted credential cleanup.")
    contain.add_argument("path", type=Path, nargs="?", default=Path(__file__).with_name("scenario_b.json"))
    contain.add_argument("--require-opa", action="store_true", help="Require an independent OPA policy check.")
    audit = commands.add_parser("audit-ca", help="Check the baseline and corrected sample access policies.")
    audit.add_argument("path", type=Path, nargs="?", help="Check one compatible local policy snapshot.")
    audit.add_argument("--require-z3", action="store_true", help="Require the Z3 solver to verify every check.")
    bench = commands.add_parser("benchmark", help="Score the first detector against 30 synthetic days.")
    bench.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Reproduce a generated capture.")
    exposure = commands.add_parser("exposure", help="Check token use after a simulated session revocation.")
    exposure.add_argument("path", type=Path, nargs="?", default=Path(__file__).with_name("scenario_c.json"))
    for command in (demo, custom, bench, sessions, contain, audit, exposure):
        command.add_argument("--json", action="store_true", help="Print the result as JSON.")
    args = parser.parse_args()
    if args.command == "demo" and args.html and not args.all:
        parser.error("--html requires demo --all")
    if args.command == "kql-demo":
        print(scenario_query(), end="")
        return
    if args.command == "benchmark":
        score = benchmark(args.seed)
        if args.json:
            print(json.dumps(score, indent=2))
        else:
            print(f"30-day synthetic mailbox benchmark | Seed {args.seed}")
            print(f"Events: {score['total_events']:,} ({score['benign_events']:,} benign)")
            print(f"Planted incidents detected: {score['confirmed_findings']} / {score['planted_incidents']}")
            print(f"False alerts: {len(score['false_alert_rule_ids'])}")
            print(f"False alerts per 10,000 benign events: {score['false_alerts_per_10000_benign_events']:.2f}")
        return
    try:
        if args.command == "demo" and args.all:
            from .showcase import html_report, run, summary
            result = run()
            if args.html:
                content = html_report(result).encode("utf-8")
                args.html.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with args.html.open("xb") as out:
                        out.write(content)
                except FileExistsError:
                    if args.html.read_bytes() != content:
                        raise ValueError("The report path already contains a different file. Choose a new path.")
            print(json.dumps(result, indent=2) if args.json else summary(result))
            return
        if args.command == "exposure":
            from .exposure import ExposureCapture, analyze, summary
            result = analyze(ExposureCapture.read(args.path))
            print(json.dumps(result, indent=2) if args.json else summary(result))
            return
        if args.command == "audit-ca":
            from .ca_audit import FIXTURES, audit_snapshot, display
            paths = [args.path] if args.path else [FIXTURES / "before.json", FIXTURES / "after.json"]
            print(display([audit_snapshot(path, args.require_z3) for path in paths], args.json))
            return
        if args.command == "contain":
            from .containment import run, summary
            from .sessions import IdentityCapture
            cases = run(IdentityCapture.read(args.path), args.require_opa)
            print(json.dumps(cases, indent=2) if args.json else summary(cases))
            return
        if args.command == "sessions":
            from .sessions import IdentityCapture, investigate
            cases = investigate(IdentityCapture.read(args.path))
            if args.json:
                print(json.dumps(cases, indent=2))
            else:
                print(f"Suspicious sessions: {len(cases)}")
                for case in cases:
                    print(f"{case['user']} | {case['session']} | Sign-ins: {', '.join(case['signin_ids'])}")
                    for change in case["changes"]:
                        print(f"  {change['kind']} {change['resource']} [{change['id']}]")
                    for path in case["role_paths"]:
                        print("  Role path: " + " -> ".join(str(node[-1]) for node in path))
            return
        capture = Capture.read(args.path)
        if args.command == "report":
            folders = export_cases(capture, args.out)
            print(f"Case packets: {len(folders)}")
            for folder in folders:
                print(folder.resolve())
            return
        findings = hunt(capture)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Could not analyze capture: {exc}\n")

    if args.json:
        print(json.dumps(findings, indent=2))
        return
    print(f"Events read: {len(capture.events)} | Findings: {len(findings)}")
    for case in findings:
        print(f"\n{case['account']} | Session {case['session_id']}")
        print(f"  {case['click_time']}  Phishing click [{case['click_id']}]")
        print(f"  {case['grant_time']}  Mail.ReadWrite granted to {case['app_id']} [{case['grant_id']}]")
        print(f"  {case['rule_time']}  Forwarding to {case['forward_to']} [{case['rule_id']}]")


if __name__ == "__main__":
    main()
