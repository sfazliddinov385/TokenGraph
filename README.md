# TokenGraph

[![TokenGraph checks](https://github.com/sfazliddinov385/TokenGraph-V3/actions/workflows/ci.yml/badge.svg)](https://github.com/sfazliddinov385/TokenGraph-V3/actions/workflows/ci.yml)

TokenGraph helps a security analyst investigate a possible Microsoft 365 account takeover. It links suspicious sign-ins to mailbox changes, newly added credentials, and activity after sign-out. Each finding includes the IDs of the records that triggered it.

[![Azure Log Analytics shows the three changes linked to session S-B.](docs/evidence/04-azure-session-detection.png)](docs/evidence/04-azure-session-detection.png)

*Azure Log Analytics returned three changes linked to session S-B in the synthetic replay. [Run the query shown above](docs/queries/session-changes-replay.kql).*

[Project results, screenshots, and test output](docs/project-results.md)

## The problem

Signing someone out can leave an inbox rule forwarding their mail or an added credential giving access to an app. Removing the wrong credential can also interrupt a working service.

## The solution

Four scheduled Microsoft Sentinel rules look for the events below. The four queries passed hosted fixture checks, including late arrivals. Live alert validation is still open. The incident report shows the supporting records. A separate local tool compares cleanup options before an analyst acts.

| Investigation | What brings it to an analyst | ATT&CK context |
|---|---|---|
| [Mailbox changes](detections/consent-mail-rule/rule.yaml) | Mailbox access granted to an app, then mail forwarded outside the organization or hidden | T1114.003, T1564.008 |
| [Suspicious session](detections/session-split/rule.yaml) | A session appears on two networks and a device, sign-in method, or credential changes | T1098.005, T1098.001 |
| [Access after sign-out](detections/post-revocation/rule.yaml) | A Graph request succeeds with a token issued before the user's sessions were revoked | T1550.001 |
| [Possible device token reuse](detections/device-token/rule.yaml) | The same device ID appears on managed Windows and then on another OS outside the network | T1078.004 |

## The impact

In a **live Entra lab**, two credentials could read the same app. After the investigator removed `REMOVE-2`, its next token request failed (HTTP 401). `KEEP-2` still obtained a token and read the app (HTTP 200). This tested new authentication for one app. [Before and after, with the Entra audit record](docs/azure-credential-investigation.md#what-changed-in-the-live-tenant)

In a **separate simulation**, signing out left three paths open. Removing the flagged device, MFA method, and app credential closed all three. The 120-user count came from the fixture. [Cleanup results and assumptions](docs/shared-app-walkthrough.md)

## Try it

With Python 3.12 or newer, run this from the project directory. The commands read the bundled lab data.

```sh
python -m pip install .
python -m tokengraph demo --all
```

<a id="run-it-on-windows"></a>

[Windows setup and commands](docs/local-lab.md#run-it-on-windows) · [Native rule setup and analyst checks](docs/native-detections.md) · [Credential audit and screenshots](docs/azure-credential-investigation.md)

Analyst runbooks cover [mailbox changes](detections/consent-mail-rule/README.md), [suspicious sessions](detections/session-split/README.md), [Graph activity](detections/post-revocation/README.md), and [device sign-ins](detections/device-token/README.md). [Design decisions](docs/design-decisions.md)

## Regression tests

The mailbox test caught 10 planted cases. One of 181 non-attack workflows also raised an alert. The other eight checks each had one planted case. These numbers describe generated data. [Evaluation and known misses](docs/evaluation.md)

[Four investigations in Azure Logs](docs/investigation-evidence.md) · [Experiments and local tools](docs/local-lab.md#commands-and-rule-details)
