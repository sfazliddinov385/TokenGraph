# Mailbox change after app consent

Open the Exchange record named by `RuleRecord` and the Entra record named by `ConsentRecord`. Record the UTC times, mailbox owner, consent initiator, app ID, granted permissions, and inbox-rule parameters. A missing client app ID limits attribution. When `SameApp` is false, the join establishes a shared account and timing.

**Triage.** Resolve any forwarding address and compare its domain with the organization's accepted domains. For a rule that marks mail read or moves it, check which messages its conditions select and where they go. Verify the business purpose with the mailbox owner or the owner of the approved app. Escalate unexplained forwarding or concealment with both source IDs. Preserve the original rule settings before an authorized change.

**Control and limit.** A normal move to a sorting folder stays quiet in the fixture. A legitimate partner forward can alert. Outlook changes logged only as `UpdateInboxRules` are outside this query. A clean result requires checking collection for both `OfficeActivity` and `AuditLogs`.

[Rule](rule.yaml) · [Fixture](../../tests/native/consent-mail-rule.json) · [Lab verification](../../docs/native-detections.md#verify-a-mailbox-case-in-the-lab)
