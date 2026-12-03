# Shared-app containment results

The [Azure investigation](azure-credential-investigation.md) shows the suspicious sign-ins and the live credential test. This page covers the local containment model.

| Action in the model | Open access paths | Modeled users with app access |
|---|---:|---:|
| Before cleanup | 4 | 120 of 120 |
| Revoke the session | 3 | 120 of 120 |
| Also remove the flagged device, MFA method, and app credential after review | 0 | 120 of 120 |

The usage snapshot `SNAP-B` assigns all 120 users to `KEY-PROD` and zero to the flagged credential `KEY-B`. The model uses that snapshot to estimate the effect of removing the flagged credential. [Source records](../tokengraph/fixtures/scenario_b.json)

From the project folder, run the model and its policy checks in PowerShell.

```powershell
.\.venv\Scripts\python.exe -m tokengraph contain --require-opa
```

## Related checks

- **What if someone actually needs that key?** A test assigns one legitimate user to the suspect key. The policy blocks removal, the access path stays open in the simulation, and all 120 users keep access. [Containment test](../tests/test_containment.py)
- **What ran in Azure?** Log Analytics ran the detection on stored synthetic events. A separate Entra test checked two live app credentials before and after one was removed. [Azure query results](azure-validation.md) · [Live credential test](azure-credential-investigation.md)
- **Can I inspect the handoff?** The verified build provides four incident packets, including the shared-app evidence, proposed actions, and PowerShell plan. [GitHub Actions run](https://github.com/sfazliddinov385/TokenGraph-V3/actions/runs/47034877087)
