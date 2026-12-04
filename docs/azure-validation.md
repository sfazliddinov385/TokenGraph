# TokenGraph V3 Azure validation

All four detection queries returned exactly one expected finding on synthetic records stored in the `log-tokengraph-v3` Azure Log Analytics workspace. The two runs covered 40 records in total.

| Scenario | Stored records | Verified finding |
|---|---:|---|
| A. Mailbox forwarding | 8 | A phishing-link click, a `Mail.ReadWrite` grant and a rule forwarding mail to `archive@outside.example` were linked to Alex's session `SESSION-A`. Evidence: `EMAIL-101`, `AUDIT-201`, `EXCH-304`. |
| B. Suspicious session | 10 | Two sign-ins used session `S-B` on different networks four minutes apart. Evidence: `SIGN-B1`, `SIGN-B2`, `CORR-B1`, `CORR-B2`. |
| C. Activity after revocation | 14 | A file download succeeded 18 minutes after session `SESSION-C` was revoked. Evidence: `REVOKE-C`, `ISSUE-C1`, `REQ-C2`, `CORR-C2`. |
| D. Possible device token replay | 8 | The same device ID, `DEV-FIN-04`, appeared in a Windows event and a Linux cloud sign-in three minutes apart. Evidence: `WAM-D1`, `CLOUD-D1`, `CORR-D1`. |

Scenario A used `TokenGraphMailbox_CL`. Scenarios B-D used a single upload to `TokenGraphReplay_CL`. The verifier read back all 32 records, checked their keys, payloads and relative event times, and ran the project's KQL against those stored rows. Azure rendered some UTC timestamps with seven trailing zeros. The verifier treated equivalent times as equal. All three findings matched the expected evidence IDs and time intervals. The temporary upload permission was removed.

## Check the replay in Azure Logs

Select a time range that includes December 3, 2026 UTC. This query returns B = 10, C = 14 and D = 8 while the records remain in retention.

```kusto
TokenGraphReplay_CL
| where RunId == "tokengraph-v3-bcd-01"
| summarize StoredRecords = count() by Scenario
| order by Scenario asc
```

The test covers detection queries over replayed data. Containment and Conditional Access outcomes were tested separately in the local simulator.

## Reproduce the stored replay

The [replay verifier](../scripts/azure_replay.py) rebuilds the 32 B–D records from the checked-in fixtures. The [screenshot 04 query](queries/session-changes-replay.kql) adds directory changes to the pair of sign-ins. Its one-day filter reflects the original run. For retained historical rows, use the original run time as the KQL clock. [Scenario A has its own query and control](scenario-a-validation.md).

Run these from the repository in Azure Cloud Shell Bash or another environment with Python and Azure CLI. The first two commands work offline. The third reads an existing workspace using your current Azure subscription.

```sh
python scripts/azure_replay.py build
python scripts/azure_replay.py kql
python scripts/azure_replay.py verify --group YOUR_GROUP --workspace YOUR_WORKSPACE
```

For a fresh synthetic replay in your own workspace, use the existing `TokenGraphReplay_CL` table and a data collection rule routing `Custom-TokenGraphReplay_CL` to it. Grant the uploader the required ingestion access on that rule. Run `python scripts/azure_replay.py send --group YOUR_GROUP --workspace YOUR_WORKSPACE --dcr YOUR_DCR` once. Use a clean working directory for receipts and supply the script's absolute path if running outside the repository. The upload writes a local receipt before sending. After ingestion, run `verify` to check all stored records, their relative timestamps and the three expected findings.
