# Delegated resource access after session revocation

Synthetic lab case C

Download file returned HTTP 200 18 minutes after revocation. [REVOKE-C, ISSUE-C1, REQ-C2, CORR-C2]
Microsoft Graph has a modeled exposure window of 60 minutes based on token expiry. [REVOKE-C, ISSUE-C1]
Exchange has a modeled exposure window of 0.5 minutes based on resource enforcement. [REVOKE-C, ISSUE-C2, ACK-C]
Delegation: alex@northwind.example -> SESSION-C -> records-agent -> api://records-mcp -> TOKEN-GRAPH-C -> Microsoft Graph. Scopes outside the recorded baseline: Sites.Read.All. [DELEGATE-C, MCP-C1, ISSUE-C1, BASE-C]

Proposed response
1. review | SESSION-C | Inspect the user's delegated grants and affected resource. Continue monitoring issued tokens until enforcement or expiry. [REVOKE-C]
   Get-MgOauth2PermissionGrant -Filter "principalId eq '$verifiedDirectoryUserId'"
