# Why TokenGraph works this way

| Decision | Reason and tradeoff |
|---|---|
| Keep each native query in its scheduled rule | The fixture runner and the Azure deployment template read that file. An analyst can trace a CI result to the deployed query. The older offline demo has different inputs and should be evaluated separately. |
| Return the original record IDs | Related timestamps can have several explanations. An analyst can retrieve the source records and check the account, target, status and exact change. |
| Treat mailbox clicks as optional context | A consent and an inbox-rule change can exist without click telemetry. Missing client IDs weaken attribution. A legitimate partner forward can trigger the same rule. |
| Use the most recent relevant ingestion time for hourly evaluation | Related events may arrive in different hours. A final half-open hourly window assigns a fixture match to one run. Actual connector delays and overlapping session matches still need checking in the target workspace. |
| Compare credential key IDs and check actual usage | Display names can repeat. A sign-in with a key ID supports use of that key. A failed record with a blank key ID needs independent client evidence. |
| Keep cleanup under analyst review | Missing usage data yields an unknown impact. The model protects emergency access and used keys. Its ordinary sequence removes reviewed access paths before final session revocation. Urgent containment can change the sequence and require a subsequent review. |
| Keep the policy and ticket experiments identifiable | Z3 explores a finite policy model. The local HTTP receiver tests the ticket format and repeat submissions. Neither establishes tenant policy coverage or delivery to a real ServiceNow instance. |

## Practice with the evidence

1. Open a fixture finding and show how both source IDs lead back to the input records.
2. Explain a normal event that could produce the mailbox finding. Identify the evidence that would decide it.
3. Compare the live fresh-authentication result with the 120-user simulation. State which observation supports each claim.
4. Explain why a day with no collected mailbox records cannot establish a false-alert rate.
5. Walk through a runbook and identify the first decision that needs the resource owner's input.

[Detection setup](native-detections.md) · [Evaluation](evaluation.md) · [Credential audit](azure-credential-investigation.md)
