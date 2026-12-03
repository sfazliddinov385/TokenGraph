import json
from functools import cache
from pathlib import Path
import shutil
import subprocess
import sys


POLICIES = Path(__file__).with_name("policies")


@cache
def rules():
    return json.loads((POLICIES / "rules.json").read_text(encoding="utf-8"))["tokengraph_rules"]


def resolve_opa() -> str | None:
    candidate = Path(sys.executable).with_name("opa.exe" if sys.platform == "win32" else "opa")
    return str(candidate) if candidate.is_file() else shutil.which("opa")


def evaluate(context: dict, opa: str | None = None) -> str:
    result = next((rule["decision"] for rule in rules()
                   if all(context.get(k) in values for k, values in rule["when"].items())), "block")
    if opa:
        try:
            check = subprocess.run(
                [opa, "eval", "--format", "json", "--fail", "--strict-builtin-errors",
                 "--data", str(POLICIES / "rules.json"), "--data", str(POLICIES / "containment.rego"),
                 "--stdin-input", "data.tokengraph.containment.decision"],
                input=json.dumps(context), text=True, capture_output=True, timeout=12, check=True,
            )
        except (subprocess.SubprocessError, OSError) as exc:
            raise ValueError(f"OPA evaluation failed: {exc}") from exc
        try:
            actual = json.loads(check.stdout)["result"][0]["expressions"][0]["value"]
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            raise ValueError("OPA returned an unreadable policy decision") from exc
        if actual != result:
            raise ValueError("OPA disagreed with the local policy decision")
    return result
