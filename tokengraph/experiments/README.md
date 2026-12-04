# Optional experiments

The four Sentinel rules can be used independently of these modules.

| Experiment | Question it checks | Limit |
|---|---|---|
| `ca_audit.py` and `policy_coverage.py` | Can an example policy allow a combination that violates a stated requirement? | The combinations and policies are bounded fixtures. Tenant policy evaluation needs separate evidence. |
| `sir_mock.py` | Can an incident packet be submitted twice to a local receiver without duplicating it? | This exercises a loopback receiver. An actual ServiceNow delivery needs its own integration test. |

The existing CLI commands and Python import paths continue to work. [How to run the experiments](../../docs/local-lab.md)
