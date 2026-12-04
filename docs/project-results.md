# TokenGraph results and evidence

## Live Entra credential checks

In the first test, two credentials could authenticate and read the same lab app. After one was deleted, a fresh sign-in with it failed. The retained credential still worked. The screenshots and audit comparison show each step. [Original investigation](azure-credential-investigation.md#what-changed-in-the-live-tenant)

![Previously published client output for the deleted and retained credentials](evidence/06-after-cleanup.png)

A follow-up answered a different question. A client that was already running could still read the app with its cached token after credential removal. The client made no token request during that read. A new client starting with an empty cache could no longer authenticate. This was one observation of an app identity. The test ended before token expiry. The screenshot above belongs to the first test.

## Four investigations on Azure

Azure Log Analytics ran four queries against 40 synthetic records in two custom tables. Each query returned its expected finding. The links open the query, the returned source IDs, and the corresponding Azure screenshot.

| Case | What Azure returned |
|---|---|
| [Mailbox forwarding](investigation-evidence.md#a-mailbox-forwarding) | The simulated grant and forwarding rule linked back to the same mailbox. |
| [Shared app](investigation-evidence.md#b-shared-app) | The app snapshot showed which key the modeled users depended on. |
| [Download after sign-out](investigation-evidence.md#c-download-after-sign-out) | A successful download linked back to a token issued before revocation. |
| [Windows and cloud sign-ins](investigation-evidence.md#d-windows-and-cloud-sign-ins) | Two sign-in records placed the same fixture device on different operating systems and networks. |

![Azure Logs showing the source records for the synthetic mailbox-forwarding case](evidence/mailbox-forwarding.jpg)

## Local tests and benchmark

The local run passed **114 Python tests** and Ruff. Running the bundled demo produced findings for all four scenarios. In the shared-app simulation, signing out reduced four access paths to three. Reviewed cleanup closed the remaining three, and all 120 modeled users retained access. [Captured command output](evidence/tool-output/local-project-checks.txt) · [Simulation inputs and assumptions](shared-app-walkthrough.md)

The generated mailbox benchmark detected all 10 planted cases. One of 181 non-attack workflows also alerted. [Benchmark output](evidence/tool-output/mailbox-benchmark.json) · [Evaluation method](evaluation.md)

## Licensed mailbox validation

The separate Microsoft 365 lab has a licensed mailbox, enabled Exchange auditing, and a saved ordinary Outlook sorting rule. The workspace showed Entra activity. The live mailbox finding remains open until the Exchange rule and Entra consent records can be matched to the source IDs in a TokenGraph finding and the ordinary sorting control has been checked. The 14-day false-alert study also remains open. [Validation procedure](native-detections.md#verify-a-mailbox-case-in-the-lab)
