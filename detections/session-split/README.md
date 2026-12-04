# Suspicious session followed by a directory change

Use `FirstRecords` and `SecondRecords` to retrieve both sign-in records. Compare their account, session ID, client, UTC times, IP addresses, and network providers. Open the Entra event named by `ChangeRecord`. Compare the actor and target with the sign-ins.

**Triage.** Check known VPN exits and ask whether the user switched networks. Identify exactly which device, authentication method, or app key changed. For credentials, compare old and new key IDs. Verify the change with the resource owner and any change ticket. Escalate an unexplained addition with the original records. A nearby audit event can belong to a different session for the same account.

**Control and limit.** The fixture includes both a key addition and a removal. Only the addition qualifies as a credential finding. A sign-in pair without a session ID cannot be joined by this rule.

[Rule](rule.yaml) · [Fixture](../../tests/native/session-split.json)
