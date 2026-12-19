# Checks masking by field in FHIR JSON. Made-up data only.
# Run it on the server's own PC, against the test server:
#   docker compose --profile test up -d --build api-test
param([string]$Url = 'http://127.0.0.1:5081', [string]$Service = 'api-test')
$script:failed = 0
$user = "test-fhir-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"

function Invoke-Server { docker compose --profile test exec -T $Service dotnet ProPHIbit.Server.dll @args }
function Test-That([string]$Name, [bool]$Ok, $Detail) {
    if ($Ok) { Write-Host "  ok    $Name" -ForegroundColor Green }
    else { $script:failed++; Write-Host "  FAIL  $Name  $Detail" -ForegroundColor Red }
}
function Send-Check([string]$Text, [string]$Event = 'PostToolUse') {
    $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @{ event = $Event; content = $Text; tool_name = 'Write' } -Compress))
    $r = Invoke-WebRequest "$Url/v1/check" -Method Post -Body $body -ContentType 'application/json; charset=utf-8' -TimeoutSec 60 -UseBasicParsing `
        -Headers @{ Authorization = "Bearer $token" } -ErrorAction Stop
    [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json
}

$phi = 'Wilhelmina', 'Quillfeather', '"Bo"', 'QX-4471-B', '111099', 'B56789', 'PA-30071', '1122445', 'pat-5521', 'cov-9917', 'claim-88123', 'bundle-70012',
    '1961-03-14', '2026-05-01', '2026-05-02', '2026-05-09', '7 Larkspur Mews', 'Oxtail Hollow', '05999', 'x5550147', 'wq@mail.example', 'V2lsaGVsbWluYSBRdWlsbGZlYXRoZXI='
$keep = 'G0299', '"2026-01"', 'org-requestor', 'preauthorization', 'ORG-ASSIGNER-1', 'extension-authorizationNumber', '"female"'

function Test-Masking([string]$Name, [string]$Text, [string[]]$Hidden = $phi, [string[]]$Kept = $keep) {
    $r = Send-Check $Text
    $left = @($Hidden | Where-Object { "$($r.masked_content)".Contains($_) })
    Test-That "${Name}: hides every detail" ($r.action -eq 'mask' -and $left.Count -eq 0) "left: $($left -join ', ')"
    $lost = @($Kept | Where-Object { -not "$($r.masked_content)".Contains($_) })
    Test-That "${Name}: keeps the rest" ($lost.Count -eq 0) "lost: $($lost -join ', ')"
    return $r.masked_content
}
function Test-Json([string]$Text) { try { $null = $Text | ConvertFrom-Json; $true } catch { $false } }

Push-Location (Split-Path $PSScriptRoot)
try {
    $token = Invoke-Server add-user $user
    $null = Invoke-Server set-setting log_only 0
    $pretty = ((Get-Content tests\fhir-request.json -Raw -Encoding UTF8) -replace "`r", '').Trim()
    $small = ($pretty -split "`n" | ForEach-Object { $_.Trim() }) -join ''

    Write-Host 'Layouts'
    $masked = Test-Masking 'indented' $pretty
    Test-That 'indented: still valid JSON' (Test-Json $masked)
    Test-That 'indented: links keep their type' ($masked.Contains('"Patient/<MRN>"') -and $masked.Contains('/fhir/Coverage/<MRN>"'))
    Test-That 'indented: placeholders name the kind of detail' ($masked.Contains('"family": "<PERSON>"') -and $masked.Contains('"birthDate": "<PATIENT_DATE>"') -and $masked.Contains('"data": "<FHIR_ATTACHMENT>"'))
    $again = Send-Check $masked
    $fields = 'PERSON', 'PATIENT_DATE', 'MRN', 'FHIR_ATTACHMENT' | Where-Object { $again.findings.type -contains $_ }
    Test-That 'indented: a masked copy can be resent' ($fields.Count -eq 0) ($again.findings | ConvertTo-Json -Compress)
    $masked = Test-Masking 'one line' $small
    Test-That 'one line: still valid JSON' (Test-Json $masked)
    $n = 0
    $null = Test-Masking 'with line numbers' (($pretty -split "`n" | ForEach-Object { $n++; "$n`t$_" }) -join "`n")
    $null = Test-Masking 'inside a prompt' "Why is `"this`" {odd} request refused?`n$small`nThanks"
    $null = Test-Masking 'cut off partway' $small.Substring(0, $small.IndexOf('"postalCode"')) ($phi | Where-Object { $_ -ne '05999' })
    $quoted = @($keep | ForEach-Object { $_.Trim('"') }); $bare = @($phi | ForEach-Object { $_.Trim('"') } | Where-Object { $_ -ne 'Bo' })
    $null = Test-Masking 'as a string in other JSON' (ConvertTo-Json @{ stdout = $small } -Compress) $bare $quoted
    $null = Test-Masking 'escaped in a command' ('curl -d "' + $small.Replace('\', '\\').Replace('"', '\"') + '"') $bare $quoted
    $emoji = [char]::ConvertFromUtf32(0x1F600)
    $r = Send-Check "$emoji$emoji {`"resourceType`":`"Patient`",`"birthDate`":`"1961-03-14`"} $emoji"
    Test-That 'emoji do not shift the mask' ($r.masked_content -eq "$emoji$emoji {`"resourceType`":`"Patient`",`"birthDate`":`"<PATIENT_DATE>`"} $emoji") $r.masked_content

    Write-Host 'Other content'
    $r = Send-Check '{"resourceType":"Microsoft.Storage/accounts","family":"standard","created":"2026-05-01"}'
    Test-That 'JSON that only looks like FHIR is left alone' ($r.action -eq 'allow') $r.masked_content
    $r = Send-Check '{"family":"standard","created":"2026-05-01","id":"abc-123"}'
    Test-That 'ordinary JSON is left alone' ($r.action -eq 'allow') $r.masked_content
    $r = Send-Check '{"resourceType":"StructureDefinition","id":"profile-claim","date":"2026-05-01","status":"active"}'
    Test-That 'FHIR definitions are left alone' ($r.action -eq 'allow') $r.masked_content
    Test-That 'the attachment placeholder cannot be written to a file' ((Send-Check '{"content":"<FHIR_ATTACHMENT>"}' 'PreToolUse').action -eq 'block')

    Write-Host 'Awkward content'
    foreach ($case in @('deep nesting', ('{"resourceType":"Patient","a":' + '[' * 5000)), @('mismatched brackets', ('{"resourceType":"Patient"' + '{' * 2500 + ']' * 2500)),
        @('many repeats', ('{"resourceType":"Patient","name":[{"family":"aaa"}],"text":{"div":"' + 'aaa' * 10000 + '"}}'))) {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        try { $null = Send-Check $case[1]; $ok = $true } catch { $ok = $false; $problem = "$_" }
        Test-That "$($case[0]): answered in $([int]$clock.Elapsed.TotalSeconds)s" ($ok -and $clock.Elapsed.TotalSeconds -lt 20) $problem
    }
} finally {
    $null = Invoke-Server disable-user $user
    Pop-Location
}
if ($script:failed) { Write-Host "$script:failed failed" -ForegroundColor Red; exit 1 }
Write-Host 'All passed' -ForegroundColor Green
