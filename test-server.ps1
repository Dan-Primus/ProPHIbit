# End-to-end test of the ProPHIbit server. Made-up data only.
# Needs an administrator token in $env:PROPHIBIT_ADMIN_TOKEN. Use a lab server: it adds log entries.
param([string]$Url = 'http://127.0.0.1:5080')

$token = $env:PROPHIBIT_ADMIN_TOKEN
if (-not $token) { Write-Host 'Set PROPHIBIT_ADMIN_TOKEN first.' -ForegroundColor Red; exit 2 }
$script:failed = 0

function Invoke-Api([string]$Method, [string]$Path, $Body, [string]$Auth = $token) {
    $request = @{ Uri = "$Url$Path"; Method = $Method; UseBasicParsing = $true; TimeoutSec = 30; Headers = @{ Authorization = "Bearer $Auth" } }
    if ($null -ne $Body) {
        $request.ContentType = 'application/json; charset=utf-8'
        $request.Body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Body -Compress))
    }
    try {
        $r = Invoke-WebRequest @request
        $data = $null
        if ($r.Content) { $data = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json }
        return @{ Status = [int]$r.StatusCode; Data = $data }
    } catch {
        if (-not $_.Exception.Response) { throw }
        return @{ Status = [int]$_.Exception.Response.StatusCode; Data = $null }
    }
}

function Test-That([string]$Name, [bool]$Ok, $Detail) {
    if ($Ok) { Write-Host "  ok    $Name" -ForegroundColor Green }
    else { $script:failed++; Write-Host "  FAIL  $Name  $($Detail | ConvertTo-Json -Compress -Depth 5)" -ForegroundColor Red }
}

function Send-Check([string]$Event, [string]$Content, [string]$Tool) {
    Invoke-Api POST '/v1/check' @{ event = $Event; content = $Content; tool_name = $Tool; session_id = 'test'; prompt_id = 'test'; machine = $env:COMPUTERNAME }
}

Write-Host 'Access'
Test-That 'health' ((Invoke-Api GET '/health').Status -eq 200)
Test-That 'wrong token is refused' ((Invoke-Api POST '/v1/check' @{ event = 'UserPromptSubmit'; content = 'hi' } 'wrong').Status -eq 401)

$logOnly = (Invoke-Api GET '/v1/admin/settings').Data.log_only
$null = Invoke-Api PUT '/v1/admin/settings/log_only' @{ value = 0 }
try {
Write-Host 'Detection'
$phi = 'Patient John Smith, phone 212-555-0147, email john.smith@example.com, was seen on 03/14/2026. MRN 84729103.'
$r = Send-Check 'UserPromptSubmit' $phi
Test-That 'prompt with PHI is masked' ($r.Data.action -eq 'mask') $r
$leaks = 'John Smith', '212-555-0147', 'john.smith@example.com', '03/14/2026', '84729103' | Where-Object { "$($r.Data.masked_content)".Contains($_) }
Test-That 'every identifier is masked' ($r.Data.masked_content -and -not $leaks) $r
Write-Host "        $($r.Data.masked_content)"
$again = Send-Check 'UserPromptSubmit' $r.Data.masked_content
Test-That 'masked copy can be resent' ($again.Data.action -eq 'allow') $again
$r = Send-Check 'PostToolUse' $phi
Test-That 'tool result with PHI is masked' ($r.Data.action -eq 'mask') $r
$r = Send-Check 'PreToolUse' '{"new_string":"name = <PERSON>"}'
Test-That 'writing a placeholder is blocked' ($r.Data.action -eq 'block') $r
$r = Send-Check 'PreToolUse' '{"command":"dotnet build"}'
Test-That 'ordinary tool call is allowed' ($r.Data.action -eq 'allow') $r
$emoji = [char]::ConvertFromUtf32(0x1F600)
$r = Send-Check 'PostToolUse' "$emoji$emoji Call 212-555-0147 now"
Test-That 'emoji do not shift the mask' ($r.Data.masked_content -eq "$emoji$emoji Call <PHONE_NUMBER> now") $r

foreach ($case in @('DOB: 03/14/1961', '03/14/1961'), @('He was born 1961-03-14', '1961-03-14'), @('Admitted 03/14/2026 to the ward', '03/14/2026'),
    @('Discharged on 3/14/26', '3/14/26'), @('She was last seen in clinic on 03/14/2026', '03/14/2026'),
    @('Medical record number: 84729103', '84729103'), @('medical record 84729103', '84729103'), @('SSN 219-09-9999', '219-09-9999')) {
    $r = Send-Check 'PostToolUse' $case[0]
    Test-That "masks: $($case[0])" ($r.Data.action -eq 'mask' -and -not $r.Data.masked_content.Contains($case[1])) $r
}

Write-Host 'Placeholder guard'
$tag = '<{0}>' -f 'PERSON'
function Test-Command([string]$Expected, [string]$Command, [string]$Tool = 'Bash') {
    $r = Send-Check 'PreToolUse' (ConvertTo-Json @{ command = $Command } -Compress) $Tool
    Test-That "${Expected}: $($Command -replace "`n", ' \n ')" ($r.Data.action -eq $Expected) $r
}
Test-Command allow "grep -rn '$tag' docs"
Test-Command allow "cd src && grep -c `"$tag`" a.txt 2>/dev/null | head -5"
Test-Command allow "Select-String -Path a.txt -Pattern '$tag'" 'PowerShell'
Test-Command allow "cat a.txt | grep '$tag' 2>&1 | wc -l"
foreach ($command in "echo '$tag' > a.txt", "echo '$tag' >> a.txt", "echo '$tag' | tee a.txt", "sed -i 's/x/$tag/' a.txt",
    "grep x ${tag}a.txt", "grep '$tag' a.txt; rm a.txt", "grep '$tag' a.txt`nrm a.txt", "echo `"`$(sed -i 's/x/$tag/' a.txt)`"",
    "echo '$tag' >/dev/nullx", "echo '$tag' >/dev/null/../a", "grep x a.txt # don't`nsed -i 's/x/$tag/' a.txt", "echo '$tag' & rm a.txt",
    "cat <<EOF > a.txt`n$tag`nEOF", "rg --pre ./run.sh '$tag'", "rg '--pre' ./run.sh '$tag'", "echo \`"; sed -i 's/x/$tag/' a.txt; echo \`"",
    "python -c `"open('a','w').write('$tag')`"", "X=1 sed -i 's/x/$tag/' a.txt", "sort -o a.txt '$tag'", "echo '$tag") {
    Test-Command block $command
}
Test-Command block "'$tag' | Set-Content a.txt" 'PowerShell'
Test-Command block "Get-Content a.txt | ForEach-Object { `$_ -replace 'x','$tag' }" 'PowerShell'
$r = Send-Check 'PreToolUse' (ConvertTo-Json @{ new_string = "grep '$tag'" } -Compress) 'Edit'
Test-That 'block: the same text in a file edit' ($r.Data.action -eq 'block') $r

Write-Host 'Ordinary work is allowed'
foreach ($text in 'Refactor the login page to use async calls.',
    'Why does https://example.com/api/v2 return 404 today?',
    'Bump version 10.0.16 released 2026-12-18 and rerun build 48291734.',
    'SELECT TOP 10 * FROM Orders WHERE CreatedAt > GETDATE()') {
    $r = Send-Check 'UserPromptSubmit' $text
    Test-That $text ($r.Data.action -eq 'allow') $r
}

Write-Host 'Bad requests'
Test-That 'unknown event' ((Send-Check 'Nonsense' 'hi').Status -eq 400)
Test-That 'missing content' ((Invoke-Api POST '/v1/check' @{ event = 'UserPromptSubmit' }).Status -eq 400)
Test-That 'oversized content' ((Send-Check 'PostToolUse' ('a ' * 250001)).Status -eq 413)

Write-Host 'Settings'
$before = (Invoke-Api GET '/v1/admin/settings').Data.log_originals
Test-That 'flag can be changed' ((Invoke-Api PUT '/v1/admin/settings/log_originals' @{ value = 1 - $before }).Status -eq 204)
Test-That 'change is visible' ((Invoke-Api GET '/v1/admin/settings').Data.log_originals -eq 1 - $before)
Test-That 'flag is restored' ((Invoke-Api PUT '/v1/admin/settings/log_originals' @{ value = $before }).Status -eq 204)
Test-That 'zero-day retention is refused' ((Invoke-Api PUT '/v1/admin/settings/retain_checks_days' @{ value = 0 }).Status -eq 400)

Write-Host 'Override'
$canOverride = (Invoke-Api GET '/v1/admin/settings').Data.allow_override
try {
    $null = Invoke-Api PUT '/v1/admin/settings/allow_override' @{ value = 0 }
    $r = Send-Check 'UserPromptSubmit' $phi
    Test-That 'is not offered when switched off' ($r.Data.can_override -eq $false)
    Test-That 'and is refused' ((Invoke-Api POST '/v1/override' @{ check_id = $r.Data.check_id }).Status -eq 403)
    $null = Invoke-Api PUT '/v1/admin/settings/allow_override' @{ value = 1 }
    $r = Send-Check 'UserPromptSubmit' $phi
    Test-That 'is offered for a masked prompt' ($r.Data.action -eq 'mask' -and $r.Data.can_override) $r
    Test-That 'is recorded' ((Invoke-Api POST '/v1/override' @{ check_id = $r.Data.check_id }).Status -eq 204)
    Test-That 'only once' ((Invoke-Api POST '/v1/override' @{ check_id = $r.Data.check_id }).Status -eq 404)
    Test-That 'is offered for an image' ((Send-Check 'Media' 'Not checked: image').Data.can_override)
    $r = Send-Check 'UserPromptSubmit' 'Refactor the login page to use async calls.'
    Test-That 'is not offered when nothing was found' ($r.Data.can_override -eq $false)
    Test-That 'and an allowed check cannot be overridden' ((Invoke-Api POST '/v1/override' @{ check_id = $r.Data.check_id }).Status -eq 404)
    Test-That 'an unknown check cannot be overridden' ((Invoke-Api POST '/v1/override' @{ check_id = [Guid]::NewGuid() }).Status -eq 404)
} finally { $null = Invoke-Api PUT '/v1/admin/settings/allow_override' @{ value = $canOverride } }

Write-Host 'Log only'
Test-That 'images are blocked when enforcing' ((Send-Check 'Media' 'Not checked: image').Data.action -eq 'block')
Test-That 'mode is enforce' ((Invoke-Api GET '/mode').Data.log_only -eq $false)
Test-That 'can be turned on' ((Invoke-Api PUT '/v1/admin/settings/log_only' @{ value = 1 }).Status -eq 204)
Test-That 'mode is log only' ((Invoke-Api GET '/mode').Data.log_only -eq $true)
$r = Send-Check 'UserPromptSubmit' $phi
Test-That 'PHI is allowed, and still reported' ($r.Data.action -eq 'allow' -and $r.Data.log_only -and $null -eq $r.Data.masked_content -and $r.Data.findings) $r
Test-That 'placeholder writes are allowed' ((Send-Check 'PreToolUse' '{"new_string":"name = <PERSON>"}').Data.action -eq 'allow')
Test-That 'images are allowed' ((Send-Check 'Media' 'Not checked: image').Data.action -eq 'allow')
} finally { $null = Invoke-Api PUT '/v1/admin/settings/log_only' @{ value = $logOnly } }

if ($script:failed) { Write-Host "`n$script:failed test(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "`nAll tests passed" -ForegroundColor Green
