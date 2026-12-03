# TokenGraph V3

TokenGraph is a local identity investigation lab. It connects suspicious activity with its source records and shows what different containment decisions would leave exposed.

<a id="see-the-azure-investigation"></a>

## Investigate a shared app in Azure

Two sign-ins used session `S-B` four minutes apart on different networks. In Azure Log Analytics, TokenGraph linked that session to a new device, an MFA method, and an app credential. The screenshot shows the query running against the lab's stored replay.

[![Azure Log Analytics query with three results for session S-B: DEVICE-B, FACTOR-B, and KEY-B](docs/evidence/04-azure-session-detection.png)](docs/evidence/04-azure-session-detection.png)

**[Run the query in Azure Data Explorer](https://help.kusto.windows.net/Samples?web=1&autorun=false&querysrc=https%3A%2F%2Fraw.githubusercontent.com%2Fsfazliddinov385%2FTokenGraph-V3%2Fmain%2Fdocs%2Fqueries%2Fshared-app.kql)**. Sign in with a Microsoft account if prompted, then select **Run**. The query includes the public lab records. Open the `UsersByCredential` cell on the `KEY-B` row to see the usage snapshot. It lists 0 modeled users on `KEY-B` and 120 on `KEY-PROD`. [Read the KQL](docs/queries/shared-app.kql)

In a separate live Entra test, both app credentials initially worked. After I removed `REMOVE-2`, its next token request returned HTTP 401. `KEEP-2` still received a token and read the app through Microsoft Graph. [See the Entra audit record and before-and-after results](docs/azure-credential-investigation.md#what-changed-in-the-live-tenant)

## Run the local scenarios

Run all four scenarios from the project folder:

```powershell
.\.venv\Scripts\python.exe -m tokengraph demo --all
```

| Scenario | What to look for |
|---|---|
| A. Mailbox | A phishing click, app consent, and an external forwarding rule on the same account. |
| B. Shared app | Session revocation leaves three entry points. The reviewed cleanup preserves access for 120 modeled users. |
| C. Delegated access | A human session delegates to an agent and an MCP service. A downstream Graph token is used 18 minutes after revocation. A separate request with a mismatched audience receives HTTP 403. |
| D. Hybrid device | Windows endpoint and cloud logs report conflicting activity for the same account and device. The finding calls for investigation. The before/after policy audit runs alongside it. |

Add `--json` for source event IDs, delegation edges, policy evidence, and containment results. `demo --all` uses the local containment decision table. Run `contain --require-opa` separately to verify OPA. The hybrid check uses a ten-minute window and the capture's managed-network list. It reports a possible replay from normalized logs. It cannot establish how a token was acquired.

To export an HTML investigation report with expandable evidence for each case:

```powershell
.\.venv\Scripts\python.exe -m tokengraph demo --all --html outputs\tokengraph-v3-demo.html
```

## Run the full V3 lab

| Command (after `python -m tokengraph`) | What you can verify |
|---|---|
| `signals` | Detects a device-code sign-in by itself, an unapproved grant or credential, and an unusual refresh followed by a file-download burst. |
| `benchmark --all` | Scores nine types of findings across scenarios A–D against their expected source IDs. |
| `audit-ca --extended --require-z3 --json` | Shows a concrete test profile for each missed control and checks the fixed configuration. |
| `report --all --deliver-local --out outputs/verified-packets` | Creates four evidence packets, sends each ticket to a temporary local ServiceNow-compatible endpoint and reads it back. |

The 30-day mixed benchmark (seed 42) processed 56,762 synthetic records. It found all 18 expected findings and produced one extra mailbox alert. Precision was 94.74%, recall was 100%, and the false-alert rate was 0.18 per 10,000 benign records. Findings can share evidence, such as a refresh and a burst of five downloads. These figures measure this lab workload.

The behavior detector accepts a validated JSON capture (`signals path/to/capture.json`). The baseline lists trusted network numbers, first-party app IDs and approved change event IDs. A burst means five distinct files in ten rolling minutes for the same account, session and app. The first-party rule also requires a successful unfamiliar-network refresh with offline access before the downloads. The matching KQL uses the normalized columns documented by `tokengraph/verify_activity_kql.py` and the same reviewed baseline. The public-demo parity check sends only the bundled synthetic sample and its negative control.

The original four scenario queries were verified on 40 stored synthetic records in Azure Log Analytics. [Azure validation results](docs/azure-validation.md)

Each packet contains the source records, incident brief, ticket JSON and reviewable PowerShell. Running the generated plan prints the proposed commands. The shared-app simulation compares those actions with the access graph and accounts for legitimate users. The possible device-replay finding requires ownership confirmation. For an already issued token, the report records the remaining exposure window.

The extended policy check covers two employee cohorts, three platforms, browser and native clients, ordinary and device-code flows, MFA and protected sessions. Both finite enumeration and Z3 check the same five requirements. Profiles describe the sample policies. The mock ticket server binds only to loopback for the duration of the command. Install `.[sir]` to use FastAPI, or use the built-in HTTP server. A repeat delivery with identical content reuses the ticket within the same mock session.

The mailbox KQL also ran on Microsoft’s hosted Log Analytics demo workspace. It returned one finding for the bundled sample and zero when the forwarding address was changed to an internal domain. [Results and PowerShell steps](docs/scenario-a-validation.md)

## Run the demo on Windows

From the project folder with Python 3.12 or newer and the project environment set up, run:

```powershell
.\.venv\Scripts\python.exe -m tokengraph demo
```

The sample contains eight synthetic events. Expect one finding for `alex@northwind.example`. The report links click `EMAIL-101`, permission grant `AUDIT-201`, and forwarding rule `EXCH-304`. It also includes a second user, an internal forwarding rule, and a rule that only sorts mail for comparison.

To set up a fresh environment, run `python -m venv .venv` followed by `.\.venv\Scripts\python.exe -m pip install -e ".[test]"`. To run the tests or analyze your own copy of the sample, use:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m tokengraph hunt .\tokengraph\scenario_a.json --json
```

## What qualifies as a finding

The click must carry a phishing verdict. The same account must then grant an app `Mail.ReadWrite` and create a forwarding rule to a domain outside the capture's internal domain list. The grant and the rule must share a session ID. All three events must occur in order within 30 minutes of the click. If several earlier events qualify, the timeline shows the nearest matching grant and click.

This is a lead for an analyst to investigate. The rule connects records by account, session, and time. The capture uses a small normalized JSON schema, runs in local DuckDB, and uses no live credentials.

## Run the 30-day mailbox benchmark

```powershell
.\.venv\Scripts\python.exe -m tokengraph benchmark
```

This generates 30 days of synthetic mail activity across 200 accounts. Ten planted incidents are mixed with ordinary clicks, internal forwards, grants with limited permissions, and activity from unrelated sessions. The detector receives only events. The scorer compares all three evidence IDs with a separate answer key. Use `--json` for the metrics and unmatched rule IDs, or `--seed 7` to vary users, times, and ordering within the same scenarios.

On the default seed (42), the detector caught all ten planted mailbox incidents in 50,973 events. One approved partner forward also triggered an alert because the upstream system incorrectly labeled an earlier click as phishing. That gives 10 correct alerts out of 11 and about 0.20 false alerts per 10,000 benign events. Use `benchmark --all` for the mixed workload.

## Compare cleanup plans for a shared app (Part 5)

```powershell
.\.venv\Scripts\python.exe -m tokengraph contain
```

The command investigates Scenario B, then compares two responses in memory. Revoking Alex's session leaves three independent ways back in: the added device, MFA method, and app credential. The second response models the result if an analyst approves all four targeted changes. The sample's legitimate users rely on a different credential, so all 120 retain access. An in-use credential is protected, and a capture without credential usage reports an unknown user impact. Already-issued access tokens are a separate scenario.

Add `--json` to see the source event behind each proposed action, remaining entry points, and users retaining access in each simulation. All response actions are local projections. The CLI never changes a tenant.

The local evaluator reads the same decision table as the Rego policy. With OPA in the virtual environment's Scripts folder or on PATH, the CLI also checks each decision with OPA. To require the engine and run the native policy tests:

```powershell
.\.venv\Scripts\opa.exe test .\tokengraph\policies --fail-on-empty
.\.venv\Scripts\python.exe -m tokengraph contain --require-opa
```

## Check sample access policies (Part 6)

```powershell
.\.venv\Scripts\python.exe -m pip install "z3-solver>=4.12,<5"
.\.venv\Scripts\python.exe -m tokengraph audit-ca --require-z3
```

The demo checks two requirements for simulated employee browser sign-ins: phishing-resistant MFA for a finance app and MFA for security information registration. In the baseline, finance requires ordinary MFA and the registration rule is in report-only mode. The corrected fixture enforces both requirements. The audit prints the result for each and, with `--json`, the matching enabled policy IDs.

The local model evaluates the grant choices for Windows, macOS, and Linux. Z3 independently checks whether each modeled policy set implies the required control. A policy that denies all access is reported as blocked. Without Z3, `audit-ca` can run the finite checks alone. `--require-z3` fails if solver verification is unavailable.

The sample JSON uses a limited subset of Microsoft Graph's policy fields. The audit rejects unsupported conditions. Its results apply to the sample identities, targets, and controls. It reads local files and never changes an Entra tenant.

## Follow activity after revocation (Part 7)

```powershell
.\.venv\Scripts\python.exe -m tokengraph exposure
```

Alex's session is revoked at 11:00 UTC. The sample Graph token expires at noon. The Exchange resource acknowledges enforcement for its token at 11:00:30. At 11:18, the Graph token successfully downloads a file. The alert carries correlation ID `CORR-C2`. A denied mailbox call and another employee's successful request are included as controls.

Add `--json` for the window, token ID, issuance event, and request evidence. Matching requires a token issued before the revocation and a successful request strictly after it. A CAE-capable token without a matching resource acknowledgement uses expiry as its upper bound. A success after that bound is reported as a discrepancy. Times and token relationships come from the local fixture. The normalized KQL query is in `tokengraph/queries/post_revocation_activity.kql`.
