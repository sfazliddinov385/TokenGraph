# What the tests establish

## Evidence so far

| Evidence | Observation | What it measures |
|---|---|---|
| Live Entra credential change | Both keys obtained a token and read the lab app. After deletion, the removed key returned 401 and the retained key still returned 200. | New app authentication for one lab app. [Audit and before/after evidence](azure-credential-investigation.md) |
| Azure workspace replay | Four expected investigations on 40 synthetic events stored in two custom tables. | The original replay queries on Azure. [Evidence](azure-validation.md) |
| Native-table KQL on Microsoft's hosted engine | The rule queries returned the labeled records below and zero duplicate results for the next hourly window on the same fixtures. | Query behavior for the supplied table shapes and cases. The harness supplies event arrivals and tenant settings. Each rule now has delayed arrivals with explicit visibility cutoffs and a following-hour duplicate check. [Cases and runnable checks](../tests/native) |
| Native mailbox records in the original synthetic replay workspace | On December 3, 2026, a read-only 30-day query returned 8 visible replay records, 0 Exchange `OfficeActivity` rows and 0 Entra `AuditLogs` rows. | Open. The result covers that workspace and the querying account. Empty, unavailable and inaccessible native tables can all give a zero here. [Count query](queries/workspace-coverage.kql) · [Capture procedure](native-detections.md#verify-a-mailbox-case-in-the-lab) |

## Native-query cases

| Rule | Expected matches on the fixtures | Controls and limits |
|---|---|---|
| Mailbox | External forwarding, an RSS folder move, and mark-as-read after consent | Internal forwarding, ordinary sorting, a different owner, failed action and a change before consent stay quiet. A legitimate external forward can look identical. |
| Suspicious session | A device change between the sign-ins and an app update adding a key | A key removal and an earlier device change stay quiet. Activity on the same network provider can be missed. |
| Post-revocation | A burst of successful requests grouped by user, app and revocation, with an exact distinct request count | A newer token, a denied request and another user's request stay quiet. Non-Graph calls are outside this rule. |
| Device | The same device and account at the inclusive ten-minute boundary | An earlier outside sign-in, a later sign-in and another managed-network IP stay quiet. A missing device ID breaks the link. |

Run `python tests/native/verify.py` after installing the test extras. It submits the checked-in synthetic fixtures to Microsoft's public Log Analytics demo workspace. It checks exact source IDs, including the consent or revocation supporting each finding. The returned IDs and controls are more informative than a count alone.

### Coverage matrix

Each row describes a labeled fixture. The hosted job checks the exact positive and supporting IDs and checks the next hour for duplicates. A third run changes one input and expects the documented miss. Later windows introduce delayed records, competing matches or both. The session case repeats at the next-day lookback boundary. The run log records actual results.

| Rule | Expected source IDs | Ordinary control | Known miss exercised |
|---|---|---|---|
| Mailbox | `external`, `hidden`, `read`, `delegated`, each linked to `consent` | Ordinary sorting | Exchange reports the rule event only as `UpdateInboxRules`. |
| Session | `between`, `add-key`, each linked to the two sign-in source records | Credential removal | The interactive sign-in lacks a session ID. |
| Graph after revocation | One finding for the two requests in the first app burst, a separate app, and the later revocation. Sample IDs and distinct request counts are checked. | Denied request | Graph omits the token issue time. |
| Device | `external` → `win` | Known VPN range | The managed sign-in lacks a device ID. |

[Input changes](../tests/native/coverage-gaps.json) · [Hosted query checks](../tests/native/verify.py)

For a published release, the checks attach the test results, coverage, hosted query output, and incident packets in one archive named for the commit. Each pull request also runs the checks independently.

## Legacy regression suite

With seed 42, the mailbox rule found 10 planted chains. One of 181 non-attack workflows also triggered the rule. An approved partner forward followed a mislabeled click. The generator also produced 50,400 lone background clicks that could never complete the chain. The mixed test adds one planted case for each of eight other checks. Changing the seed varies times and accounts within the same scenarios. [Mailbox generator](../tokengraph/benchmark.py) · [Mixed generator](../tokengraph/suite_benchmark.py)

## False alerts in normal use

1. Record the rule version, commit, workspace, UTC window and approved mailbox roster privately. Set the mailbox list in the [daily coverage query](queries/mailbox-observation-days.kql) and select at least 15 days in the portal.
2. Run the query after 14 complete UTC days. Sum `ActiveMailboxes` across days for observed mailbox-days. It counts approved mailbox owners with an Exchange record on each day.
3. Verify connector health and time gaps separately. A quiet mailbox, a missing owner field and a connector outage can each produce a zero. Record which intervals had verified collection. Check late, missing and negative delays with the [ingestion-delay query](queries/ingestion-delay.kql).
4. Count distinct consent and rule record ID pairs during the study. Review each pair. Record confirmed false alerts, incidents and unresolved cases separately. Divide confirmed false alerts by verified, observed mailbox-days only when coverage is known.

A field precision or recall figure is unavailable. A useful baseline requires a known observation period, normally used mailboxes and apps, and an analyst verdict on each alert. For a 14-day lab study, record active mailbox-days, rule version, connector coverage, missing intervals, alert IDs and dispositions. Include benign activities that resemble the scenarios, such as a partner forward, a VPN switch or an approved key rotation. Report the count of reviewed and unresolved alerts alongside the denominator. Zero alerts in a workspace with missing logs provides no estimate.
