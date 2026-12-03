# External mailbox forwarding

Synthetic lab case A

alex@northwind.example granted invoice-reader access and created a rule forwarding mail to archive@outside.example. [EMAIL-101, AUDIT-201, EXCH-304]

Proposed response
1. review | alex@northwind.example | Confirm the account and incident with its owner before revoking sign-in sessions. [AUDIT-201]
   Revoke-MgUserSignInSession -UserId $verifiedUserId
2. review | invoice-reader | Verify the user-specific delegated grant, its scopes, and its directory object ID. [AUDIT-201]
   Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId $verifiedGrantId
3. review | archive@outside.example | Export the rule settings. Confirm the mailbox, rule identity, and destination before disabling it. [EXCH-304]
   Disable-InboxRule -Identity $verifiedMailboxRuleIdentity
