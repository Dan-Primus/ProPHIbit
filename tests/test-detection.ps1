# Measures live detection against the examples that ship with the server. Made-up data only.
# Fails on any missed identifier, or on more false alarms than -MaxFalseAlarms.
# Needs a token in $env:PROPHIBIT_ADMIN_TOKEN. Use a lab server: it adds log entries.
param([string]$Url = 'http://127.0.0.1:5080', [int]$MaxFalseAlarms = 3)

if (-not $env:PROPHIBIT_ADMIN_TOKEN) { Write-Host 'Set PROPHIBIT_ADMIN_TOKEN first.' -ForegroundColor Red; exit 2 }
$cases = Get-Content (Join-Path $PSScriptRoot '..\src\ProPHIbit.Server\detection-cases.json') -Raw -Encoding UTF8 | ConvertFrom-Json

function Get-Verdict([string]$Text) {
    $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @{ event = 'UserPromptSubmit'; content = $Text; session_id = 'test' } -Compress))
    Invoke-RestMethod "$Url/v1/check" -Method Post -Body $body -ContentType 'application/json; charset=utf-8' -TimeoutSec 30 `
        -Headers @{ Authorization = "Bearer $env:PROPHIBIT_ADMIN_TOKEN" } -ErrorAction Stop
}

$alarms = 0; $missed = 0; $total = 0
foreach ($text in $cases.ordinary) {
    $verdict = Get-Verdict $text
    if ($verdict.action -ne 'allow') { $alarms++; Write-Host "  false alarm  $text  ($($verdict.findings.type -join ', '))" -ForegroundColor Yellow }
}
foreach ($case in $cases.phi) {
    $verdict = Get-Verdict $case.text
    foreach ($value in $case.must_mask) {
        $total++
        if ($verdict.action -eq 'allow' -or $verdict.masked_content.Contains($value)) { $missed++; Write-Host "  MISSED  $value  in: $($case.text)" -ForegroundColor Red }
    }
}
Write-Host "False alarms: $alarms of $($cases.ordinary.Count) ordinary texts (limit $MaxFalseAlarms)"
Write-Host "Missed: $missed of $total identifiers (limit 0)"
if ($missed -or $alarms -gt $MaxFalseAlarms) { Write-Host 'FAIL' -ForegroundColor Red; exit 1 }
Write-Host 'PASS' -ForegroundColor Green
