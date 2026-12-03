# TokenGraph

TokenGraph helps analysts investigate signs of session hijacking and stolen-token use in Microsoft accounts. It connects sign-in, email, app, and device records to show what happened and what access could remain after signing the user out.

## The problem

A stolen session can let someone act as a user who already signed in. The first clue might be a cloud sign-in or a new mailbox forwarding rule. Even after an analyst signs the user out, a forwarding rule can keep sending mail or a credential added to a shared app can still work. The analyst needs to find those changes and decide what can be removed safely.

## The solution

TokenGraph reads sign-in, email, app, and device logs and puts related events on one timeline. An analyst can follow a finding back to its source records, test a cleanup plan locally, and check a saved Microsoft Entra audit record to see exactly which credential was removed.

## The impact

In the live Microsoft Entra lab, both app credentials could read the same app. The investigator deleted `REMOVE-2` and tested both again. Entra rejected a new token request with `REMOVE-2` (HTTP 401). `KEEP-2` still obtained a token and read the app through Microsoft Graph (HTTP 200). [See the credential removal in Entra and the before-and-after tests](docs/azure-credential-investigation.md#what-changed-in-the-live-tenant)

**What about the 120 users?** In TokenGraph’s separate simulation, removing the flagged device, MFA method, and app credential closed the three paths left after sign-out. All 120 modeled users kept access because they relied on a different credential. [See how TokenGraph calculated the 120-user result](docs/shared-app-walkthrough.md)

**[See the four Azure investigations, policy results, and incident reports](docs/investigation-evidence.md)**

<details>
<summary><strong>Six investigation questions and what the lab showed</strong></summary>

1. **Can an investigation start without an email alert?** Yes. An unfamiliar device-code sign-in triggered an alert on its own in both the local detector and Microsoft’s hosted query. This test used sign-in records and left the original phishing delivery method unknown. [Detection results](docs/evidence/tool-output/hosted-kql-github-actions.txt)

2. **What should an analyst check after a password reset?** The replay linked a suspicious session to a new device, a sign-in method, and an app secret. A separate case traced a mailbox forwarding rule. An automated test also linked a successful request to an access token issued before both a password reset and session revocation. Whether a refresh token could still obtain a new token after a live reset remains untested. [Shared-app timeline](docs/investigation-evidence.md#b-shared-app) · [Mailbox timeline](docs/investigation-evidence.md#a-mailbox-forwarding) · [Password-reset test](tests/test_exposure.py)

3. **Did access continue after session revocation?** In the replay, the session was revoked at 11:00 UTC. A Graph download succeeded at 11:18 using an access token issued earlier. Exchange denied a mailbox request in the same case. The 18 minutes measures the time to that download. The lab did not measure how long access lasts in a live tenant after revocation or removal of an app permission grant. [Download timeline and request IDs](docs/investigation-evidence.md#c-download-after-sign-out)

4. **Did the sign-in policies cover the intended users and apps?** The policy checker found gaps in all five requirements in the original sample, including phishing-resistant MFA for finance and protection for a desktop app’s token. All five passed after the sample policies were corrected. The results show the groups, platforms, and apps included in the check. [Before-and-after policy results](docs/evidence/tool-output/extended-policies-z3.json)

5. **Where did delegated access go, and was a device token reused?** One replay traced access from a user through an agent and an MCP service to Microsoft Graph. It found an extra permission, `Sites.Read.All`. In another replay, the same device ID appeared on Windows inside the managed network and on Linux outside it three minutes later. That flags possible token reuse. Establishing that someone stole a Windows Primary Refresh Token would require additional evidence. [Delegated access report](docs/evidence/case-reports/delegated-access.md) · [Device sign-in records](docs/investigation-evidence.md#d-windows-and-cloud-sign-ins)

6. **Could an analyst remove one credential and keep the shared app working?** Yes. Two credentials could read the same app before cleanup. After the deletion in Entra, only the retained credential could get a new token and read the app. The separate 120-user calculation used a snapshot showing which credential each modeled user depended on. [Live Entra test](docs/azure-credential-investigation.md#what-changed-in-the-live-tenant) · [120-user calculation](docs/shared-app-walkthrough.md)

</details>

<a id="see-the-azure-investigation"></a>
<a id="investigate-a-shared-app-in-azure"></a>

## An example from Azure

In the replay, Alex’s session appeared on two networks four minutes apart. The Azure Log Analytics query linked that session to a new device, a new sign-in verification method, and a new secret for a shared app. Each row below points to the audit record for one change.

[![Azure Log Analytics shows the three changes linked to session S-B.](docs/evidence/04-azure-session-detection.png)](docs/evidence/04-azure-session-detection.png)

**Try it.** Open the Azure Data Explorer query, sign in with a Microsoft account if prompted, and select **Run**. On the `KEY-B` row, open `UsersByCredential`. The sample lists zero users on the added secret (`KEY-B`) and 120 on the original (`KEY-PROD`). [Open the query in Azure](https://help.kusto.windows.net/Samples?web=1&autorun=false&querysrc=https%3A%2F%2Fraw.githubusercontent.com%2Fsfazliddinov385%2FTokenGraph-V3%2Fmain%2Fdocs%2Fqueries%2Fshared-app.kql) · [Read the KQL](docs/queries/shared-app.kql)

**Check the live result yourself.** Run the same check on two saved Entra audit records. It confirms the deletion and shows why the earlier addition fails the check. You can run it without an Azure account. [Commands and audit records](docs/azure-credential-investigation.md#check-the-audit-records-yourself)

## What else can it investigate?

| Case | What the records show |
|---|---|
| [A. Mailbox forwarding](docs/investigation-evidence.md#a-mailbox-forwarding) | One account clicks a phishing link, grants an app email permissions, then creates a rule that forwards mail outside the organization. |
| [B. Shared app](docs/investigation-evidence.md#b-shared-app) | One suspicious session adds three ways back in. The analyst can check which credential the app’s users actually depend on. |
| [C. Access after sign-out](docs/investigation-evidence.md#c-download-after-sign-out) | A file download succeeds 18 minutes after sign-out because an app still holds a valid access token. |
| [D. Device sign-ins](docs/investigation-evidence.md#d-windows-and-cloud-sign-ins) | The same account and device appear minutes apart, first on Windows inside the managed network and then on Linux outside it. The analyst has a reason to check who owns the device. |

<a id="run-the-demo-on-windows"></a>
<a id="run-the-local-scenarios"></a>

## Run it on Windows

Open PowerShell in the project folder with Python 3.12 or newer installed. These commands set up the project and run the mailbox case.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
.\.venv\Scripts\python.exe -m tokengraph demo
```

Expect **8 events and 1 finding** for `alex@northwind.example`. The timeline shows the click (`EMAIL-101`), the app permission (`AUDIT-201`), and the forwarding rule (`EXCH-304`).

With the virtual environment active, run `tokengraph demo --all` directly. You can also use `.\.venv\Scripts\tokengraph.exe demo --all` from the project folder.

Run all four cases with the first command below. The second saves an HTML report with evidence you can expand in your browser.

```powershell
.\.venv\Scripts\python.exe -m tokengraph demo --all
.\.venv\Scripts\python.exe -m tokengraph demo --all --html outputs\tokengraph-v3-demo.html
```

<a id="run-the-30-day-mailbox-benchmark"></a>

## How well did it work?

The 30-day tests used generated events with a separate answer key. A finding counts as correct when it points to the expected source records.

| Test (seed 42) | Events checked | Expected findings caught | Extra alerts | False alerts per 10,000 benign events |
|---|---:|---:|---:|---:|
| Mailbox forwarding, 200 accounts | 50,973 | 10 of 10 | 1 | About 0.20 |
| Four cases, nine types of findings | 56,762 | 18 of 18 | 1 mailbox alert | 0.18 |

Azure Log Analytics also ran all four case queries on **40 stored sample records**. [Azure validation results](docs/azure-validation.md)

<a id="run-the-full-v3-lab"></a>

## Commands and rule details

Open a section for the matching rules, test results, and commands.

<a id="what-qualifies-as-a-finding"></a>

<details>
<summary><strong>Mailbox forwarding and the 30-day tests</strong></summary>

The mailbox rule looks for three events in order, all within 30 minutes of the click.

1. The source marks the click as phishing.
2. The same account gives an app the `Mail.ReadWrite` permission.
3. The account creates a mail rule that forwards to a domain outside the capture’s list of internal domains. The permission grant and the forwarding rule must share a session ID.

The eight-event sample includes a second user, an internal forwarding rule, and a rule that only sorts mail. If more than one earlier click or grant qualifies, the timeline uses the nearest matching grant and click. The result gives an analyst a lead to check. The detector reads JSON records in a common format and queries them locally with DuckDB. It needs no live credentials.

Run the tests, analyze a copy of the mailbox sample, or run either benchmark with these commands.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m tokengraph hunt .\tokengraph\fixtures\scenario_a.json --json
.\.venv\Scripts\python.exe -m tokengraph benchmark
.\.venv\Scripts\python.exe -m tokengraph benchmark --all
```

The mailbox test mixes ten planted incidents with ordinary clicks, internal forwarding, limited app permissions, and unrelated sessions. The detector sees only the events. A separate scorer checks all three evidence IDs against the answer key. Use `--json` for metrics and unmatched rule IDs, or `--seed 7` to change the users, times, and order within the same scenarios. The default seed is 42.

The mailbox detector got 10 of 11 alerts right. The extra alert involved an approved partner forward after the source system mislabeled a click as phishing. Across all four cases, 18 of 19 alerts were correct (**94.74% precision**), and all 18 expected findings were caught (**100% recall**). Two findings can share evidence, such as a token refresh followed by five downloads.

On Microsoft’s hosted Log Analytics demo workspace, the original mailbox sample returned one finding. Changing only the forwarding destination to an internal domain returned zero. [Results and PowerShell steps](docs/scenario-a-validation.md)

</details>

<a id="compare-cleanup-plans-for-a-shared-app-part-5"></a>

<details>
<summary><strong>Compare two cleanup plans for the shared app (Part 5)</strong></summary>

```powershell
.\.venv\Scripts\python.exe -m tokengraph contain
```

The command compares signing Alex out with approving all four actions. The full plan ends the session and removes the flagged device, verification method, and app credential. It calculates which access paths stay open and which users depend on each credential. The rules protect a credential that someone uses. If the capture has no usage record, the tool reports the impact as unknown. Tokens already issued to a session are covered in Case C.

Add `--json` to see the event behind each proposed action, the paths left open, and the number of users who keep access under each plan. The comparison runs in memory. `demo --all` uses the local decision table. Add `--json` to that command for source IDs, links between the user and services, policy evidence, and cleanup results.

For an independent check, Open Policy Agent (OPA) evaluates each decision using its Rego rules. Both it and the local evaluator read the same decision table. Put OPA in the virtual environment’s `Scripts` folder or on `PATH`. If installed on `PATH`, use `opa` in place of the executable path below.

```powershell
.\.venv\Scripts\opa.exe test .\tokengraph\policies --fail-on-empty
.\.venv\Scripts\python.exe -m tokengraph contain --require-opa
```

</details>

<a id="check-sample-access-policies-part-6"></a>

<details>
<summary><strong>Check Microsoft Entra sign-in policies (Part 6)</strong></summary>

The basic audit asks two questions about employee browser sign-ins. Does the finance app require phishing-resistant multifactor authentication (MFA)? Does registering a new sign-in method require MFA? In the original sample, finance accepts ordinary MFA and the registration rule only logs what it would do. The corrected policies enforce both requirements.

```powershell
.\.venv\Scripts\python.exe -m pip install "z3-solver>=4.12,<5"
.\.venv\Scripts\python.exe -m tokengraph audit-ca --require-z3
.\.venv\Scripts\python.exe -m tokengraph audit-ca --extended --require-z3 --json
```

The local audit tries the allowed sign-in choices for Windows, macOS, and Linux. Z3, a separate program that checks logic, verifies whether the sample policies enforce each requirement. A policy that denies every sign-in is reported as blocked. `audit-ca` works with the local checks alone. `--require-z3` makes the command fail if Z3 is unavailable. Add `--json` to see which enabled policies matched.

The extended audit checks five requirements across two employee groups, all three operating systems, browsers and installed apps, regular and device-code sign-ins, MFA, and protected sessions. It shows a specific sign-in that would slip through each gap and checks the fixed policies. The local audit and Z3 test the same five requirements.

The audit reads local JSON files that use a supported subset of Microsoft Graph policy fields. It rejects unsupported conditions. Its conclusions apply to the identities, apps, and rules in those files.

</details>

<a id="follow-activity-after-revocation-part-7"></a>

<details>
<summary><strong>Trace a file download after sign-out (Part 7)</strong></summary>

```powershell
.\.venv\Scripts\python.exe -m tokengraph exposure
```

An access token lets an app call a service on someone’s behalf. In this case a user authorizes an agent, which calls a Model Context Protocol (MCP) service. A separate request using a token meant for a different service is denied (HTTP 403).

In the sample, Alex’s session is revoked at **11:00 UTC**. Exchange confirms at **11:00:30** that it has enforced revocation for its token. At **11:18**, a different token for Microsoft Graph still downloads a file. It expires at **12:00 UTC**. The download’s tracking ID is `CORR-C2`. A denied mailbox request and another employee’s successful request serve as comparisons.

If a capture also contains completed password resets, `exposure` links them to a successful call when the same account's access token was issued before the reset and used afterward for its intended service. Supply a `password_resets` list with the audit record ID (`id`), account (`account`), and timestamp with time zone (`time`) for each reset. The bundled case has no password-reset record. A successful resource call shows use of an existing access token. Whether a refresh token could obtain a new one is a separate question. [Microsoft's refresh-token revocation rules](https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens#token-revocation)

The rule requires a token issued before revocation and a successful request strictly afterward. For a token that supports Continuous Access Evaluation (CAE), a service can acknowledge when it enforces revocation. Without a matching acknowledgement, the rule uses the token’s expiry as the cutoff. It flags a successful request after the cutoff as a discrepancy.

Use `--json` for the time window, token ID, the event that issued it, and the request record. Times and links between tokens come from the sample. [Query for activity after revocation](tokengraph/queries/post_revocation_activity.kql)

</details>

<details>
<summary><strong>Other sign-in alerts and device checks</strong></summary>

```powershell
.\.venv\Scripts\python.exe -m tokengraph signals
.\.venv\Scripts\python.exe -m tokengraph signals path/to/capture.json
```

The command validates the JSON file, then checks for an unfamiliar device-code sign-in, an unapproved grant of sensitive app permissions, an unapproved app credential, or a burst of downloads. A device-code sign-in can trigger an alert on its own. The rules use a list of trusted network numbers, first-party app IDs, and approved change event IDs.

A burst means at least five distinct files downloaded in any ten-minute period by the same account, session, and app. Another rule links those downloads to a successful token refresh by a first-party app on an unfamiliar network. The refresh must request offline access before the downloads.

The Kusto Query Language (KQL) version uses the same fields and list of approved activity. A check on Microsoft’s public demo workspace compares the results using only the bundled synthetic sample and a second sample with the suspicious pattern removed. [Field definitions and comparison code](tokengraph/verify_activity_kql.py)

Case D compares Windows device records with cloud sign-ins over ten minutes. It uses the list of managed networks in the sample. The four-case run also shows the access policy audit before and after the sample policies are fixed. The logs can flag possible reuse of a token. Determining how someone obtained it requires other evidence.

</details>

<details>
<summary><strong>Export evidence and test ticket delivery</strong></summary>

```powershell
.\.venv\Scripts\python.exe -m tokengraph report --all --deliver-local --out outputs/verified-packets
```

The command creates four case folders. Each contains the source records, an incident summary, a ticket in JSON, and a PowerShell plan for an analyst to review. Running the plan prints the proposed commands. For the shared app, the report uses the relationships between users, credentials, and the app to estimate the effect of each action. For possible device-token reuse, it calls for confirmation of device ownership. For an already-issued token, it records how long the token could still grant access.

The delivery test sends each ticket to a temporary ServiceNow-compatible server on the same computer and reads it back. Sending identical content twice in the same server session reuses the ticket. The server accepts only local connections and runs for the duration of the command. Install `.[sir]` to use FastAPI. Without that optional package, the test uses Python’s built-in HTTP server.

</details>
