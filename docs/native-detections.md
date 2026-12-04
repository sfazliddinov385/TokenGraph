# Investigate Microsoft 365 logs with TokenGraph

Use the four rules with a single organization's Microsoft Sentinel workspace. Each returns a UTC event time, an account, and a source record ID. The query and its schedule live together in each `rule.yaml`. Azure Log Analytics executed the rules on labeled fixtures. A capture from a connected lab tenant is the next evidence milestone. [Evaluation](evaluation.md)

| Rule and required logs | First checks | Known gap |
|---|---|---|
| [Mailbox](../detections/consent-mail-rule/rule.yaml) · Exchange `OfficeActivity` and Entra `AuditLogs` | Open the rule and consent records. Verify the destination, the mailbox owner, who approved the app, and whether the client app IDs match. If available, look up [earlier link clicks](../detections/mailbox-click-context.kql). | Outlook changes recorded only as `UpdateInboxRules`, unreadable folders or unresolved forwarding aliases can be missed. A normal partner forward or mark-as-read rule can alert. |
| [Session](../detections/session-split/rule.yaml) · interactive and non-interactive Entra sign-ins plus `AuditLogs` | Inspect both sign-in IDs, compare the networks with VPN history, and verify the added method, device or key with its owner. For an app update, compare the old and new key IDs. | The audit join uses account and time. Two sessions on one account can both match. The same provider, non-browser-only sign-ins or a missing session ID can hide a case. |
| [Graph activity](../detections/post-revocation/rule.yaml) · Entra `AuditLogs` and `MicrosoftGraphActivityLogs` | Compare token issue time, the revocation and the successful request. Check the app, resource, user and request ID. Verify the revocation operation name in this tenant. | A successful request establishes access at that instant. It does not establish how the caller acquired the token or when access ended. Other services need their own logs. |
| [Device](../detections/device-token/rule.yaml) · interactive and non-interactive Entra sign-ins | Match the device ID, managed state, owner and egress IPs. Check whether a VPN, proxy or OS reporting change explains the pair. | Only managed Windows to outside non-Windows IPv4 observations are covered. Two operating systems alone cannot establish theft of a device token. |

## Configure the rules

Install the test extras with `python -m pip install -e ".[test]"`. Write a local JSON settings file with four arrays. Use lowercase mailbox domains for `acceptedDomains`, IPv4 office or VPN egress CIDRs for `managedRanges`, integer autonomous system numbers for `trustedAsns`, and reviewed Microsoft client application IDs for `approvedApps`. An empty approved-app list is valid. The mailbox and device rules ship without assumptions about the tenant's networks or domains.

Run `python scripts/sentinel_template.py settings.json outputs/sentinel-rules.json`. The generated Azure resource-group template takes the Log Analytics workspace name as its `workspace` parameter. All four rules start disabled. A Sentinel administrator can review the rendered queries, verify the connectors and enable the rules after checking historical results. In the portal, compare the source IDs in the query results with the original Exchange, Graph or Entra entries.

The schedule runs hourly. The query uses the last completed UTC hour of ingestion and a longer event-time window for the join. Recheck ingestion delay, retries, multi-session matches, and duplicates in the actual workspace. Re-running the same scheduled hour can return the same evidence IDs. No field is currently collecting production alert rates.

## Verify a mailbox case in the lab

1. Verify that Entra consent events reach `AuditLogs` and Exchange inbox-rule events reach `OfficeActivity`. Record the connected workspace, UTC time and authorized test mailbox privately.
2. Use an approved app and a benign test-mailbox action such as marking a uniquely named test message as read. Record the actual consent and rule-change IDs separately before evaluating the query. Graph's mailbox-rule creation permission is `MailboxSettings.ReadWrite`. Other mail permissions provide context when they precede a rule. [Microsoft Graph permissions](https://learn.microsoft.com/en-us/graph/api/mailfolder-post-messagerules?view=graph-rest-1.0#permissions)
3. Check the raw records for the initiator, mailbox owner, operation, result and rule parameters. Account and timing alone support an investigation. A matching client app ID strengthens attribution.
4. Run the mailbox query for the completed UTC hour containing the latest ingestion. For an older capture, set `runEnd` to the hour immediately following that ingestion and use a portal time range covering both source events. Compare both returned IDs with the independently recorded IDs. Confirm the ordinary sorting event exists in Exchange before scoring it as a quiet control. Repeat for the next completed hour to check for a duplicate. If Exchange has no source record or the result omits either ID, record the check as inconclusive.
5. Save the expected IDs alongside the returned IDs and record any missed or unrelated result. Share sanitized copies only, with consistent aliases for the same accounts and record IDs. Close out the temporary test rule according to the lab owner's process.

## Review an app credential

The [credential usage query](../detections/credential-usage.kql) groups service principal sign-ins by key ID and credential type. Match the key ID to the app owner's inventory. An empty result can mean missing logs, an infrequent job, or no sign-ins in the window. Both credentials were used in the published Entra test. Published screenshots cover fresh authentication after deletion. In a separate lab check an already-running app used a cached token once after key removal. The follow-up output is private, and the test ended before token expiry.

The local model still accepts old captures. A matched change goes to review unless the capture carries a separate analyst `confirmation_record`. Break-glass accounts block the modeled actions. Positive key use blocks removal. For a key to qualify as unused in the model, the snapshot needs both a zero count in `key_signins` and explicit app-owner verification in `owner_verified_unused_keys`. A shared app still requires review. The proposed sequence lists removals before final session revocation. An active incident may require immediate revocation and another check after cleanup. The model itself changes no accounts.

## Design decisions

- The mailbox rule can run without a click verdict. Mailbox owners can consent directly to an app. Optional click evidence helps reconstruct delivery.
- The local mailbox regression detector keeps its original click-and-session contract. Its SQL uses `QUALIFY` to select one nearest chain per rule, so another matching click cannot multiply the finding.
- The native session rule can link by account and time when the audit record lacks a session ID. The local replay has an explicit session field and can make a stronger link.
- The Z3 experiment checks a finite set of sample policies. The ServiceNow-compatible local server tests packet delivery and repeated submissions. Both experiments have their own scope. [Local commands](local-lab.md)
