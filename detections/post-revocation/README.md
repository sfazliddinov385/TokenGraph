# Microsoft Graph activity after user session revocation

Open the Entra audit event named by `RevocationRecord` and the Graph activity event named by `RequestId`. Verify that the audit action succeeded and targeted the same user. Put token issue time, revocation time, and request time in UTC order. Check the resource path, HTTP status, and client app.

**Triage.** Identify the resource accessed and ask its owner whether the action was expected. If several revocations exist, check which one the query paired with the request. Preserve both IDs and the scope of the access before escalating. One successful request gives one observed time. It does not establish when the token stopped working.

**Control and limit.** The fixture excludes a denied request, a newer token and a different user. Missing token issue time prevents the time comparison. This rule covers user activity in Graph. An app-only credential rotation is a separate piece of evidence.

[Rule](rule.yaml) · [Fixture](../../tests/native/post-revocation.json)
