# Present the shared-app case in 90 seconds

A suspicious sign-in involves an application used by 120 people. The analyst has two questions. What access survives session revocation? Which credential can the team remove while keeping the application working?

![Three stages of the synthetic incident. Four open access paths become three after session revocation and zero after reviewed cleanup. All 120 modeled users keep access.](shared-app-replay.gif)

## What to open

For a portfolio review, open the [project homepage](../README.md). The 15-second replay is visible there. For a live demo, open PowerShell in the project folder with the existing Python environment. The two commands below run locally.

## 1. Show the evidence

```powershell
.\.venv\Scripts\python.exe -m tokengraph sessions
```

> “Two sign-ins used Alex’s session four minutes apart on different networks. That gave me a reason to investigate. The audit trail then linked the same session to a new device, an MFA method, and a credential on a shared app.”

| What to point to | Source record |
|---|---|
| Two sign-ins in session `S-B` | `SIGN-B1` at 10:00 UTC and `SIGN-B2` at 10:04 UTC |
| Device `DEVICE-B` registered | `AUD-B1` |
| MFA method `FACTOR-B` added | `AUD-B2` |
| Credential `KEY-B` added to `operations-sync` | `AUD-B3` |

Each ID is in the [original synthetic capture](../tokengraph/scenario_b.json).

## 2. Show what survives cleanup

```powershell
.\.venv\Scripts\python.exe -m tokengraph demo --all |
    Select-String -Pattern 'Session revocation left','modeled users retain access'
```

> “Revoking Alex’s session closes one path. The device, MFA method, and app credential still give access in the model. I compared that result with a plan that also removes those three items after review.”

| Response | Open access paths | Modeled users with app access |
|---|---:|---:|
| Before cleanup | 4 | 120 of 120 |
| Revoke the session | 3 | 120 of 120 |
| Revoke the session and approve the three targeted removals | 0 | 120 of 120 |

> “I’d keep the shared app and review the specific key. The usage snapshot shows all 120 users rely on `KEY-PROD` and zero rely on `KEY-B`. That’s the evidence for removing just `KEY-B`.”

## If someone asks how it was tested

- **What if someone actually needs that key?** A test assigns one legitimate user to the suspect key. The policy blocks removal, the access path stays open in the simulation, and all 120 users keep access. [Containment test](../tests/test_containment.py)
- **Did this run in Azure?** The session detection query ran against stored synthetic records in Azure Log Analytics. The cleanup and user-impact comparison ran locally. [Azure results](azure-validation.md)
- **Can I inspect the handoff?** The verified build provides four incident packets, including the shared-app evidence, proposed actions, and PowerShell plan. [GitHub Actions run](https://github.com/sfazliddinov385/TokenGraph-V3/actions/runs/47034877087)
