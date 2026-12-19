# Curl smoke test for the local Presidio containers. Use made-up data only.
# Usage: .\test-presidio.ps1 [-Text "..."] [-MinScore 0.4]
param(
    [string]$Text = 'Patient John Smith, phone 212-555-0147, email john.smith@example.com, was seen on 03/14/2026. MRN 84729103.',
    [double]$MinScore = 0
)

$analyzer = 'http://127.0.0.1:5002'
$anonymizer = 'http://127.0.0.1:5001'

function Stop-Test([string]$Message) {
    Write-Host "FAIL: $Message" -ForegroundColor Red
    exit 1
}

# JSON goes to curl over stdin, which avoids PowerShell's quoting problems.
function Invoke-CurlPost([string]$Url, [string]$Json) {
    $out = $Json | curl.exe -sS --fail-with-body -m 30 -H 'Content-Type: application/json' --data-binary '@-' $Url
    if ($LASTEXITCODE -ne 0) { Stop-Test "POST $Url (curl exit $LASTEXITCODE) $out" }
    return ($out -join "`n")
}

Write-Host '1. Health'
foreach ($url in $analyzer, $anonymizer) {
    $health = curl.exe -sS -f -m 10 "$url/health"
    if ($LASTEXITCODE -ne 0) { Stop-Test "$url/health (curl exit $LASTEXITCODE)" }
    Write-Host "   $health"
}

Write-Host "`n2. Analyze"
$body = @{ text = $Text; language = 'en'; score_threshold = $MinScore } | ConvertTo-Json -Compress
$found = Invoke-CurlPost "$analyzer/analyze" $body
$entities = $found | ConvertFrom-Json
foreach ($e in $entities) {
    Write-Host ('   {0,-18} {1,5:N2}  {2}' -f $e.entity_type, $e.score, $Text.Substring($e.start, $e.end - $e.start))
}

Write-Host "`n3. Anonymize"
$body = '{"text":' + (ConvertTo-Json $Text -Compress) + ',"analyzer_results":' + $found + '}'
$masked = (Invoke-CurlPost "$anonymizer/anonymize" $body | ConvertFrom-Json).text
Write-Host "   Before: $Text"
Write-Host "   After:  $masked"

# With the default text, check that each identifier is really gone.
if (-not $PSBoundParameters.ContainsKey('Text')) {
    Write-Host "`n4. Check"
    $leaks = 0
    foreach ($value in 'John Smith', '212-555-0147', 'john.smith@example.com', '03/14/2026', '84729103') {
        if ($masked.Contains($value)) { $leaks++; Write-Host "   LEAKED  $value" -ForegroundColor Red }
        else { Write-Host "   masked  $value" -ForegroundColor Green }
    }
    if ($leaks) { Stop-Test "$leaks identifier(s) not masked" }
    Write-Host "`nPASS" -ForegroundColor Green
}
