# From a suspicious session to a live credential test

Can an investigator remove one app credential and keep the app working with another? On December 3, 2026, both credentials could read the same lab app through Microsoft Graph. After the investigator deleted `REMOVE-2`, Entra rejected its next token request. `KEEP-2` could still read the app.

## What TokenGraph detected

TokenGraph's KQL ran in Azure Log Analytics against the stored Scenario B replay. Two successful sign-ins used session `S-B` on different networks four minutes apart. The query joined the session to three later audit records. `AUD-B1` registered a device, `AUD-B2` added an MFA method, and `AUD-B3` added the app credential `KEY-B`. That last record prompted the live test below. [Query in screenshot 04](queries/session-changes-replay.kql) · [Scenario B records](../tokengraph/fixtures/scenario_b.json)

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

## Check the audit records yourself

Two successful events in the personal lab's Entra audit log have the same activity name, **Update application – Certificates and secrets management**. One added a key. The other removed it. TokenGraph compares the key IDs under **Modified Properties → KeyDescription** to tell which happened.

| December 3, 2026 (UTC) | Keys before → after | What the event shows |
|---|---|---|
| [18:20:55](evidence/entra-audit/addition.json) | 3 → 4 | Entra added `REMOVE-2`. The cleanup check rejects this event. |
| [18:32:25](evidence/entra-audit/removal.json) | 4 → 3 | Only the ID for `REMOVE-2` disappeared. The ID for `KEEP-2` was present on both sides. |

The two JSON files contain selected fields copied from the portal's Activity, Target(s), and Modified Properties views. The timestamps were converted from Central time to UTC. Each file preserves the original order and text of both key lists. The files include public lab key identifiers and omit the operator's personal details. The screenshot above shows the removal record.

After installing TokenGraph, run these commands in PowerShell from the repository root. The same three IDs apply to both records.

```powershell
$keys = @(
    '--app',      '621dfaf9-a32d-44ca-9ea0-18ce9b6d3d78'
    '--removed',  'a6899ecf-a7ac-4eba-86ba-e9372da1d141'
    '--retained', '8f6027ac-d9fb-4bcd-b947-6fecb8a4c8a4'
)
.\.venv\Scripts\python.exe -m tokengraph verify-cleanup docs/evidence/entra-audit/removal.json @keys
.\.venv\Scripts\python.exe -m tokengraph verify-cleanup docs/evidence/entra-audit/addition.json @keys
```

The first command prints **Verified**. The second prints **Unverified** and lists `REMOVE-2` under **Added**. TokenGraph verifies the change recorded at that time. The before-and-after Microsoft Graph requests above independently show which credential could still sign in.

For another application, supply its application **object ID**, the two credential **key IDs**, and a saved Microsoft Graph directory audit record. The command also accepts a list of records or a Graph `value` array. If multiple changes match, use `--event-id` to select a record by its audit ID. Use `--json` for scripts. Exit code `0` means the expected key alone disappeared and the retained key stayed. Code `1` means the recorded change differed. Code `2` means the input could not establish a single usable change. [Microsoft Graph directory audit fields](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)

## Lab setup and the 120-user result

The app started with zero secrets. The first pair was named `KEEP` and `REMOVE`. The live checks above used a second pair, `KEEP-2` and `REMOVE-2`.

![Entra shows the new lab app with zero client secrets](evidence/01-before-credentials.png)

![The initial KEEP and REMOVE credentials listed in Entra](evidence/02-initial-credentials.png)

The directory screenshot captured the import in progress at **38 users**. After it finished, filtering the directory to the lab usernames returned **120 accounts**. The live credential test checked the app identity. Individual user access was not tested. The **120/120 retained access** result comes from TokenGraph's containment simulation. [Simulation and source evidence](shared-app-walkthrough.md)

![Entra Users page showing 38 users during the lab import](evidence/03-directory-import.png)
