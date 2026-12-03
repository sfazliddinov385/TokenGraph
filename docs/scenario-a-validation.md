# Mailbox detector validation

Microsoft’s hosted Azure Monitor Log Analytics demo workspace ran the TokenGraph mailbox query on December 3, 2026 (UTC). The query used the eight events in `tokengraph/fixtures/scenario_a.json` as an inline table. This checks how the KQL runs on Microsoft’s service. Tenant log collection and the mapping into `TokenGraphMailbox_CL` require a separate workspace check.

| Run | Change to the eight events | Expected findings | Observed findings |
|---|---|---:|---:|
| Bundled scenario | Original events | 1 | 1 |
| Internal forwarding control | Changed only the destination of `EXCH-304` to `archive@ops.northwind.example` | 0 | 0 |

The hosted result matched all ten fields returned by the local DuckDB detector, with timestamps compared in UTC. The account was `alex@northwind.example`, the session was `SESSION-A`, the app was `invoice-reader`, and the destination was `archive@outside.example`.

| Event | UTC on November 17, 2026 | Evidence ID |
|---|---|---|
| Phishing click | 10:02 | `EMAIL-101` |
| Mail.ReadWrite granted | 10:04 | `AUDIT-201` |
| External forwarding rule created | 10:09 | `EXCH-304` |

## Repeat both checks in PowerShell

From the project folder, run the following with the project’s Python environment installed. `DEMO_KEY` is Microsoft’s published key for its public sample workspace. The script sends only the bundled synthetic query.

```powershell
$query = (.\.venv\Scripts\python.exe -m tokengraph kql-demo) -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'Could not load the sample query.' }
$uri = 'https://api.loganalytics.azure.com/v1/workspaces/DEMO_WORKSPACE/query'
$headers = @{ 'X-Api-Key' = 'DEMO_KEY' }
$control = $query.Replace('"archive@outside.example"', '"archive@ops.northwind.example"')
if ($control -eq $query) { throw 'The forwarding control did not change the fixture.' }
$cases = [ordered]@{ Original = $query; InternalForward = $control }
foreach ($case in $cases.GetEnumerator()) {
    $body = @{ query = $case.Value } | ConvertTo-Json -Compress
    $result = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -ContentType 'application/json' -Body $body -ErrorAction Stop
    if ($result.error -or $result.tables.Count -ne 1) { throw 'The service did not return a complete result.' }
    $table = $result.tables[0]
    $expected = if ($case.Key -eq 'Original') { 1 } else { 0 }
    if ($table.rows.Count -ne $expected) { throw "$($case.Key) returned $($table.rows.Count) rows, expected $expected." }
    Write-Output "$($case.Key) returned $($table.rows.Count) finding(s)."
    foreach ($row in $table.rows) { $row -join ' | ' }
}
```

Microsoft documents the public endpoint and sample workspace in [Access the Azure Monitor Log Analytics API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api).
