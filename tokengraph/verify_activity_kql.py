"""Compare the bundled synthetic fixture with Microsoft's public Log Analytics demo."""
import json
from pathlib import Path
from urllib.request import Request, urlopen

from .exposure import utc
from .signals import BehaviorCapture, SAMPLE, detect


def inline_query(sample):
    data = []
    for e in sample.events:
        fields = [f"datetime({utc(e.time)})", *(json.dumps(x) for x in (e.id,e.kind,e.account,e.session,e.app)),
                  str(e.success).lower(), "long(null)" if e.asn is None else str(e.asn),
                  "dynamic("+json.dumps(e.scopes)+")", json.dumps(e.resource or "")]
        data.append(", ".join(fields))
    table = ("let TokenGraphActivity_CL = datatable(TimeGenerated:datetime,EventId:string,Kind:string,"
             "Account:string,SessionId:string,AppId:string,Success:bool,ASN:long,Scopes:dynamic,Resource:string)[\n"
             + ",\n".join(data) + "\n];\n")
    return table + (Path(__file__).with_name("queries")/"identity_activity.kql").read_text(encoding="utf-8")


def verify():
    sample = BehaviorCapture.read(SAMPLE)
    # Only the repository's bundled synthetic fixture is sent to this public demo.
    for name in ("fixture","approved changes and repeated file"):
        if name != "fixture":
            for event in sample.events:
                if event.kind == "download":
                    event.resource = "same-file"
                if event.kind == "device_code":
                    event.asn = 64512
            sample.events = [e for e in sample.events if e.id not in {"GR-1","KEY-1"}]
        request = Request("https://api.loganalytics.azure.com/v1/workspaces/DEMO_WORKSPACE/query",
                          data=json.dumps({"query":inline_query(sample)}).encode(),
                          headers={"X-Api-Key":"DEMO_KEY","Content-Type":"application/json"})
        with urlopen(request, timeout=30) as response:
            result = json.load(response)
        if result.get("error") or len(result.get("tables",[])) != 1:
            raise ValueError("Log Analytics returned a partial or invalid response")
        columns = [col["name"] for col in result["tables"][0]["columns"]]
        if columns != ["Rule","Account","SessionId","AppId","Evidence"]:
            raise ValueError(f"Unexpected result schema: {columns}")
        actual = sorted((rule, account, session, app, tuple(json.loads(ids) if isinstance(ids,str) else ids))
                        for rule,account,session,app,ids in result["tables"][0]["rows"])
        expected = sorted((r["rule"], r["account"], r["session"],r["app"],tuple(r["evidence"])) for r in detect(sample))
        if actual != expected:
            raise ValueError(f"KQL and DuckDB differ for {name}: {actual!r} versus {expected!r}")
        print(f"{name}: {len(actual)} matching findings")


if __name__ == "__main__":
    verify()
