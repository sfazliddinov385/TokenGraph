# TokenGraph investigation evidence

On December 3, 2026, Azure Log Analytics ran the four investigations below against the lab’s stored records. The accounts and incident events in those records are synthetic. The credential removal in case B was a separate action on a real Microsoft Entra app.

| Open a case | The question it answers |
|---|---|
| [A. Mailbox forwarding](#a-mailbox-forwarding) | Which click and permission grant led to mail being forwarded outside the organization? |
| [B. Shared app](#b-shared-app) | Which credential can be removed while the app keeps working? |
| [C. Download after sign-out](#c-download-after-sign-out) | Did an app still use a token after the session was revoked? |
| [D. Windows and cloud sign-ins](#d-windows-and-cloud-sign-ins) | Why did one device ID appear on two operating systems? |
| [Policy checks and detection accuracy](#policy-checks-and-detection-accuracy) | Which cleanup actions passed review, and how often did the detectors get the right answer? |
| [Incident reports and tickets](#incident-reports-and-tickets) | What does an analyst receive after a finding? |

## A. Mailbox forwarding

Azure returned one row for Alex’s mailbox. `EMAIL-101` was the phishing click, `AUDIT-201` granted the app `invoice-reader` permission to read and write mail, and `EXCH-304` forwarded mail to `archive@outside.example`. Changing the forwarding destination to an internal domain in a separate control test produced zero findings. [Workspace query](queries/mailbox-forwarding.kql) · [Control test](scenario-a-validation.md) · [Incident report](evidence/case-reports/mailbox.md)

![Azure Log Analytics shows the click, permission grant and external forwarding destination on one row.](evidence/mailbox-forwarding.jpg)

## B. Shared app

Two sign-ins used the same session four minutes apart. TokenGraph linked the session to a device, a verification method, and an app credential. Signing out left those three access paths open in the model. The stored usage record shows why targeted cleanup spared the app’s users. All 120 modeled users used `KEY-PROD`. Zero used `KEY-B`. [Azure detection screenshot](evidence/04-azure-session-detection.png) · [Incident report](evidence/case-reports/shared-app.md)

![Azure Log Analytics displays snapshot SNAP-B with 120 users on the existing key and zero on the added key.](evidence/credential-usage.jpg)

**Live credential check.** Before cleanup, both secrets could sign in and read the same Entra app. After the investigator removed `REMOVE-2`, its next token request returned 401. `KEEP-2` still got a fresh token and read the app. This test measured app authentication. The 120-user access result above comes from the model. [Before and after, with the Entra audit log](azure-credential-investigation.md#what-changed-in-the-live-tenant)

## C. Download after sign-out

On November 19 in the recorded timeline, Alex’s session was revoked at **11:00 UTC**. Microsoft Graph accepted a file download at **11:18 UTC** using a token issued before sign-out. Azure returned the revocation, issuance and request IDs together with HTTP 200. The denied mailbox request and another user’s successful request both fell outside the matching rule. [Workspace query](queries/post-signout-download.kql) · [Source records](../tokengraph/fixtures/scenario_c.json)

![Azure result shows 11:00, 11:18, Download file, HTTP 200, and the three records that matched.](evidence/post-signout-download.jpg)

The incident report traces the token from Alex through `records-agent` and the records service to Graph. It identifies `Sites.Read.All` as a permission outside the baseline. A separate request to the wrong service returned 403. The exposure calculation gives Graph 60 minutes until token expiry and Exchange 30 seconds until it acknowledged revocation. [Incident report](evidence/case-reports/delegated-access.md) · [Delegation records](../tokengraph/fixtures/delegation_c.json) · [Exposure calculation](evidence/tool-output/token-exposure.json)

## D. Windows and cloud sign-ins

The Windows record placed `DEV-FIN-04` on a managed network at **14:00 UTC**. Three minutes later a successful cloud sign-in reported Linux on an outside network for the same account and device ID. The investigator can follow `WAM-D1`, `CLOUD-D1`, and `CORR-D1` back to the records. The finding calls for checking device ownership and network history. These records alone cannot establish how the token was obtained. [Workspace query](queries/device-signins.kql) · [Source records](../tokengraph/fixtures/scenario_d.json) · [Incident report](evidence/case-reports/device.md)

![Azure joins the Windows record at 14:00 and Linux record at 14:03 for dev-fin-04.](evidence/device-signins.jpg)

The workspace queries above read `TokenGraphMailbox_CL` or `TokenGraphReplay_CL`. To rerun them in that workspace, include December 3, 2026 UTC in the time range while the records are retained. Cases C and D display the original event times inside those stored records. [Record counts and validation](azure-validation.md)

## Policy checks and detection accuracy

| What ran | What it returned | Inspect the output |
|---|---|---|
| Open Policy Agent | All seven policy tests passed. Signing out reduced four modeled access paths to three. Approved targeted cleanup reduced three to zero. The policy blocked deleting the app and locking the account. | [Runner output](evidence/tool-output/opa-github-actions.txt) · [Original GitHub Actions job](https://github.com/sfazliddinov385/TokenGraph-V3/actions/runs/47180999938/job/144519923178#step:8:1) |
| Z3 sign-in policy checks | The original configuration missed both basic requirements and all five extended requirements. The corrected configuration covered them. The extended results include a sign-in example for each gap. | [Two basic checks](evidence/tool-output/policies-z3.json) · [Five extended checks](evidence/tool-output/extended-policies-z3.json) |
| DuckDB and Microsoft-hosted KQL | Both found the same five alerts for device-code sign-in, app permissions, an app credential, downloads, and a token refresh. Both returned zero on the control input. | [Alert IDs and evidence](evidence/tool-output/activity-rules.json) · [Hosted query output](evidence/tool-output/hosted-kql-github-actions.txt) · [Original job](https://github.com/sfazliddinov385/TokenGraph-V3/actions/runs/47180999938/job/144519922527#step:5:1) |
| 30-day mailbox benchmark, seed 42 | 10 of 10 planted incidents in 50,973 events. One approved partner forward also triggered an alert. | [Mailbox scores and false-alert ID](evidence/tool-output/mailbox-benchmark.json) |
| 30-day mixed benchmark, seed 42 | 18 of 18 expected findings in 56,762 records, with one extra alert. The output lists the evidence behind that alert. | [Scores for each of the nine rules](evidence/tool-output/mixed-benchmark.json) |

## Incident reports and tickets

TokenGraph exported four incident packets. Each contains the source evidence, a short report, a ticket in JSON, proposed actions, and PowerShell for review. The runner submitted all four tickets to a **local ServiceNow-compatible test server**. Each submission returned HTTP 201 and each readback returned HTTP 200. [Four delivery receipts](evidence/tool-output/ticket-receipts.json) · [Read all four case reports](evidence/case-reports) · [GitHub Actions handoff step](https://github.com/sfazliddinov385/TokenGraph-V3/actions/runs/47180999938/job/144519923178#step:12:1)

The Python suite passed 88 tests on Ubuntu. The Windows run passed 86 and skipped two. [Ubuntu results](https://github.com/sfazliddinov385/TokenGraph-V3/actions/runs/47180999938/job/144519923178#step:7:1) · [Windows results](https://github.com/sfazliddinov385/TokenGraph-V3/actions/runs/47180999938/job/144519922956#step:5:1) · [Setup and commands](../README.md#run-it-on-windows)
