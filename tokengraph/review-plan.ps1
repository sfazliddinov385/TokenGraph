# Print the proposed commands and evidence for review.
Get-Content -LiteralPath (Join-Path $PSScriptRoot 'proposed-actions.json') -Raw -Encoding UTF8 |
    ConvertFrom-Json |
    ForEach-Object { $_ } |
    Select-Object step, target, evidence_id, review, command
