# From a suspicious session to a live credential test

Can an investigator remove one app credential and keep the app working with another? On December 3, 2026, both credentials could read the same lab app through Microsoft Graph. After the investigator deleted `REMOVE-2`, Entra rejected its next token request. `KEEP-2` could still read the app.

## What TokenGraph detected

TokenGraph's KQL ran in Azure Log Analytics against the stored Scenario B replay. Two successful sign-ins used session `S-B` on different networks four minutes apart. The query joined the session to three later audit records. `AUD-B1` registered a device, `AUD-B2` added an MFA method, and `AUD-B3` added the app credential `KEY-B`. That last record prompted the live test below. [Detection rule](../tokengraph/queries/session_split.kql) · [Scenario B records](../tokengraph/scenario_b.json)

![Azure Log Analytics results linking session S-B to DEVICE-B, FACTOR-B and KEY-B](evidence/04-azure-session-detection.png)

[Run the same investigation on the public replay in Azure Data Explorer](https://help.kusto.windows.net/Samples?web=1&autorun=false&querysrc=https%3A%2F%2Fraw.githubusercontent.com%2Fsfazliddinov385%2FTokenGraph-V3%2Fmain%2Fdocs%2Fqueries%2Fshared-app.kql). Select **Run** to inspect the audit rows and the modeled credential-use counts. [Query source](queries/shared-app.kql)

To test why this session matched, add `64520` to `trusted_asns` and run the query again. Both sign-ins now come from networks on the trusted list, and the result drops from three audit rows to zero.

## What changed in the live tenant

**18:30:05 UTC · Both credentials worked.** The check requested a fresh Entra token separately with each secret, then used each token to read the service principal for `TokenGraph-Credential-Lab`. Both token requests and both Graph reads returned HTTP 200.

![Before cleanup, KEEP-2 and REMOVE-2 each receive HTTP 200 from Entra and Microsoft Graph](evidence/05-before-cleanup.png)

**18:32:25 UTC · The investigator removed one credential.** In the Entra audit event, compare the display names inside the `KeyDescription` property. `REMOVE-2` appears only under **Old Value**. `KEEP-2` appears under both **Old Value** and **New Value**. The portal displays the event in Central time as 12:32:25 p.m.

![Azure audit log with REMOVE-2 present before the change and absent afterward, while KEEP-2 remains](evidence/07-entra-audit-credential-removal.png)

**18:33:13 UTC · The same check ran again.** `KEEP-2` received a fresh token and read the same app. Entra rejected `REMOVE-2` with HTTP 401 and `AADSTS7000215`. With no token, the check skipped the Graph read for that credential.

![After cleanup, KEEP-2 succeeds at both steps and REMOVE-2 receives HTTP 401 at the token request](evidence/06-after-cleanup.png)

## Lab setup and the 120-user result

The app started with zero secrets. The first pair was named `KEEP` and `REMOVE`. The live checks above used a second pair, `KEEP-2` and `REMOVE-2`.

![Entra shows the new lab app with zero client secrets](evidence/01-before-credentials.png)

![The initial KEEP and REMOVE credentials listed in Entra](evidence/02-initial-credentials.png)

The directory screenshot captured the import in progress at **38 users**. After it finished, filtering the directory to the lab usernames returned **120 accounts**. The live credential test checked the app identity. Individual user access was not tested. The **120/120 retained access** result comes from TokenGraph's containment simulation. [Simulation and source evidence](shared-app-walkthrough.md)

![Entra Users page showing 38 users during the lab import](evidence/03-directory-import.png)
