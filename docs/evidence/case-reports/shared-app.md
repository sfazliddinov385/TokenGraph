# Suspicious session and shared application credential

Synthetic lab case B

Two sign-ins used session S-B on different networks. [SIGN-B1, SIGN-B2, CORR-B1, CORR-B2]
Session revocation alone leaves 3 modeled entry points. Applying the reviewed plan leaves 0. [SIGN-B2, AUD-B1, AUD-B2, AUD-B3]
operations-sync retains 120 of 120 modeled users after cleanup. [SNAP-B]
Policy blocks deleting the shared app and locking the account. [SIGN-B2, AUD-B1, AUD-B2, AUD-B3]

Proposed response
1. review | S-B | Verify the affected user. Revocation applies to the user's sign-in sessions. [SIGN-B2]
   Revoke-MgUserSignInSession -UserId $verifiedUserId
2. review | DEVICE-B | Confirm the rogue registration and resolve its directory object ID. [AUD-B1]
   Remove-MgDevice -DeviceId $verifiedDirectoryDeviceObjectId
3. review | FACTOR-B | Verify ownership, exact method ID and type. This command applies only to a Microsoft Authenticator method. [AUD-B2]
   Remove-MgUserAuthenticationMicrosoftAuthenticatorMethod -UserId $verifiedUserId -MicrosoftAuthenticatorAuthenticationMethodId $verifiedAuthenticatorMethodId
4. review | KEY-B | Resolve the owning application object and key ID. Verify that no legitimate user relies on this key. [AUD-B3]
   Remove-MgApplicationPassword -ApplicationId $verifiedApplicationObjectId -KeyId $verifiedUnusedKeyId
