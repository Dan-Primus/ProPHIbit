# End-to-end test of the rules page: drafts, safety checks, publishing and going back. Made-up data only.
# It publishes rules, so it runs against the test server, which has its own database:
#   docker compose --profile test up -d --build api-test
param([string]$Url = 'http://127.0.0.1:5081', [string]$Service = 'api-test')
$script:failed = 0
$id = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$names = @{ manager = "test-manager-$id"; second = "test-second-$id"; investigator = "test-investigator-$id"; administrator = "test-administrator-$id"; plugin = "test-plugin-$id" }

function Invoke-Server { docker compose --profile test exec -T $Service dotnet ProPHIbit.Server.dll @args }

function Test-That([string]$Name, [bool]$Ok, $Detail) {
    if ($Ok) { Write-Host "  ok    $Name" -ForegroundColor Green }
    else { $script:failed++; Write-Host "  FAIL  $Name  $($Detail | ConvertTo-Json -Compress -Depth 6)" -ForegroundColor Red }
}

function Invoke-Site([string]$Path, $Body, $Session, [hashtable]$Headers = @{ 'X-ProPHIbit' = '1' }) {
    $request = @{ Uri = "$Url/$Path"; Method = 'GET'; UseBasicParsing = $true; TimeoutSec = 60; Headers = $Headers }
    if ($Session) { $request.WebSession = $Session }
    if ($null -ne $Body) {
        $request.Method = 'POST'; $request.ContentType = 'application/json; charset=utf-8'
        $request.Body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Body -Compress -Depth 10))
    }
    try {
        $r = Invoke-WebRequest @request
        $text = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray())
        return @{ Status = [int]$r.StatusCode; Data = $(if ($text) { $text | ConvertFrom-Json }) }
    } catch {
        if (-not $_.Exception.Response) { throw }
        $stream = $_.Exception.Response.GetResponseStream()
        $null = $stream.Seek(0, 'Begin')
        $text = (New-Object IO.StreamReader($stream)).ReadToEnd()
        return @{ Status = [int]$_.Exception.Response.StatusCode; Data = $(if ($text) { $text | ConvertFrom-Json }) }
    }
}

function Connect-Site([string]$Name, [string]$Role) {
    $password = Invoke-Server add-site-user $Name $Role
    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $r = Invoke-Site 'site/sign-in' @{ name = $Name; password = $password } $session
    if ($r.Status -ne 200) { throw "Could not sign in as $Role ($($r.Status)). Wait a minute and try again." }
    return $session
}

function Get-Rules { (Invoke-Site 'site/rules' $null $manager).Data }
function Copy-Rules($Rules) { $Rules | ConvertTo-Json -Depth 10 | ConvertFrom-Json }
function Send-Check([string]$Text, [string]$Event = 'UserPromptSubmit') {
    (Invoke-Site 'v1/check' @{ event = $Event; content = $Text } $null @{ Authorization = "Bearer $token" }).Data
}
function New-Pattern([string]$Type, [string]$Regex, [double]$Score = 0.6, [string[]]$Context = @()) {
    [pscustomobject]@{ type = $Type; regex = $Regex; score = $Score; context = $Context; note = '' }
}

Push-Location $PSScriptRoot
try {
    $token = Invoke-Server add-user $names.plugin
    $manager = Connect-Site $names.manager 'rule-manager'
    $second = Connect-Site $names.second 'rule-manager'
    $investigator = Connect-Site $names.investigator 'investigator'
    $administrator = Connect-Site $names.administrator 'administrator'

    Write-Host 'Access'
    Test-That 'refused without signing in' ((Invoke-Site 'site/rules').Status -eq 401)
    foreach ($path in 'site/rules', 'site/rules/versions/1') {
        Test-That "$path is refused to an investigator" ((Invoke-Site $path $null $investigator).Status -eq 403)
        Test-That "$path is refused to an administrator" ((Invoke-Site $path $null $administrator).Status -eq 403)
    }
    foreach ($path in 'draft', 'draft/discard', 'try', 'try-image', 'test', 'publish', 'examples', 'examples/1/remove') {
        Test-That "rules/$path is refused to an investigator" ((Invoke-Site "site/rules/$path" @{} $investigator).Status -eq 403)
    }
    Test-That 'a rule manager cannot read the log' ((Invoke-Site 'site/log/search' @{} $manager).Status -eq 403)
    Test-That 'a rule manager cannot read the audit trail' ((Invoke-Site 'site/audit' @{} $manager).Status -eq 403)

    # Start from the rules that ship with the server, whatever an earlier run left behind.
    $shipped = (Get-Content src\ProPHIbit.Server\policy.json -Raw | ConvertFrom-Json).version
    $null = Invoke-Site 'site/rules/publish' @{ rules = (Invoke-Site "site/rules/versions/$shipped" $null $manager).Data; based_on = (Get-Rules).current.version; note = 'Starting rules for a test' } $manager
    $start = Get-Rules
    $original = $start.current.version
    Test-That 'rules load' ($start.current.types.PERSON -and $start.built_in -contains 'PERSON' -and @($start.examples).Count -ge 100) $start.current.version

    Write-Host 'Drafts'
    $draft = Copy-Rules $start.current
    $draft.types.PERSON = 0.7
    Test-That 'a draft is saved' ((Invoke-Site 'site/rules/draft' @{ rules = $draft; based_on = $original } $manager).Status -eq 204)
    Test-That 'and comes back' ((Get-Rules).draft.types.PERSON -eq 0.7)
    Test-That 'but not to someone else' ($null -eq (Invoke-Site 'site/rules' $null $second).Data.draft)
    Test-That 'and changes nothing' ((Send-Check 'hello').policy_version -eq $original)
    $null = Invoke-Site 'site/rules/draft/discard' @{} $manager
    Test-That 'it can be discarded' ($null -eq (Get-Rules).draft)
    Test-That 'a malformed draft is refused' ((Invoke-Site 'site/rules/draft' @{ rules = @{ types = 5 }; based_on = $original } $manager).Status -eq 400)

    Write-Host 'Bad rules are refused'
    function Test-Refused([string]$Name, [string]$Expected, [scriptblock]$Change) {
        $bad = Copy-Rules $start.current
        & $Change $bad
        $r = Invoke-Site 'site/rules/test' @{ rules = $bad } $manager
        Test-That $Name ($r.Status -eq 400 -and "$($r.Data.problems)" -match $Expected) $r
    }
    Test-Refused 'invalid pattern' "isn't valid" { param($r) $r.patterns += New-Pattern 'MRN' '[0-9' }
    Test-Refused 'pattern that can match nothing' 'match nothing' { param($r) $r.patterns += New-Pattern 'MRN' '[0-9]*' }
    Test-Refused 'slow pattern: nested repeats' 'too slow' { param($r) $r.patterns += New-Pattern 'MRN' '(a+)+$' }
    Test-Refused 'slow pattern: open-ended repeat' 'too slow' { param($r) $r.patterns += New-Pattern 'MRN' '\w+@\w+' }
    Test-Refused 'slow pattern: letters then digits' 'too slow' { param($r) $r.patterns += New-Pattern 'MRN' '[A-Z]+-[0-9]+' }
    Test-Refused 'slow pattern: digit groups' 'too slow' { param($r) $r.patterns += New-Pattern 'MRN' '([0-9]+-?)+x' }
    Test-Refused 'slow pattern: limited but nested' 'too slow' { param($r) $r.patterns += New-Pattern 'MRN' '(a{1,50}){1,50}$' }
    Test-Refused 'slow pattern: very high limit' 'too slow' { param($r) $r.patterns += New-Pattern 'MRN' '\w{1,5000}@' }
    Test-Refused 'pattern that only .NET understands' "Presidio can't use it" { param($r) $r.patterns += New-Pattern 'MRN' "(?'n'[0-9]{7})" }
    Test-Refused 'phrase as a nearby word' 'single words' { param($r) $r.patterns += New-Pattern 'MRN' '\b[0-9]{7}\b' 0.3 @('medical record') }
    Test-Refused 'score that never reaches the cutoff' 'never reach' { param($r) $r.patterns += New-Pattern 'MRN' '\b[0-9]{7}\b' 0.5 }
    Test-Refused 'cutoff of 0' 'cutoff must be' { param($r) $r.types.PERSON = 0 }
    Test-Refused 'type that nothing can find' 'never find' { param($r) $r.types | Add-Member MEMBER_ID 0.5 }
    Test-Refused 'bad type name' 'capital letters' { param($r) $r.types | Add-Member 'member id' 0.5 }
    Test-Refused 'word that is both caught and ignored' 'both' { param($r) $r.always_catch | Add-Member LOCATION @('Docker') }
    Test-Refused 'everything switched off' 'at least one' { param($r) $r | Add-Member off @($r.types.PSObject.Properties.Name) -Force }
    $good = Copy-Rules $start.current
    $good.patterns += New-Pattern 'MRN' '\b[A-Z+*]{2}\+?[0-9]{7,9}(?:-[0-9]{1,3})?\b'
    Test-That 'a limited pattern with + in a set is accepted' ((Invoke-Site 'site/rules/test' @{ rules = $good } $manager).Status -eq 200)
    Test-That 'checks still work' ((Send-Check 'Patient John Smith').action -eq 'mask')

    Write-Host 'Adding a rule'
    $draft = Copy-Rules $start.current
    $draft.types | Add-Member MEMBER_ID 0.5
    $draft.patterns += New-Pattern 'MEMBER_ID' '\bMB[0-9]{8}\b'
    $draft.always_catch | Add-Member LOCATION @('Northgate Clinic')
    $text = 'Member MB12345678 visited Northgate Clinic'
    $r = Invoke-Site 'site/rules/try' @{ rules = $draft; text = $text } $manager
    Test-That 'trying it shows old and new' ($r.Data.now -match 'MB12345678' -and $r.Data.draft -eq 'Member <MEMBER_ID> visited <LOCATION>') $r
    $r = Invoke-Site 'site/rules/test' @{ rules = $draft } $manager
    Test-That 'the test finds nothing missed' ($r.Data.report.draft.missed -eq 0 -and $r.Data.report.identifiers -ge 23) $r.Data.report
    Test-That 'and lists the changes as safe' (@($r.Data.changes).Count -eq 3 -and -not ($r.Data.changes.loosens -contains $true)) $r.Data.changes
    Test-That 'publishing needs a note' ((Invoke-Site 'site/rules/publish' @{ rules = $draft; based_on = $original; note = 'short' } $manager).Status -eq 400)
    Test-That 'publishing unchanged rules is refused' ((Invoke-Site 'site/rules/publish' @{ rules = $start.current; based_on = $original; note = 'nothing is different' } $manager).Status -eq 400)
    $null = Invoke-Site 'site/rules/draft' @{ rules = $draft; based_on = $original } $manager
    $r = Invoke-Site 'site/rules/publish' @{ rules = $draft; based_on = $original; note = 'Member IDs, asked for by John Smith' } $manager
    $first = $r.Data.version
    Test-That 'it can be published' ($r.Status -eq 200 -and $first -ne $original) $r
    $check = Send-Check $text
    Test-That 'it applies to the next check' ($check.policy_version -eq $first -and $check.masked_content -eq 'Member <MEMBER_ID> visited <LOCATION>') $check
    $now = Get-Rules
    Test-That 'the draft is gone and the version is listed' ($null -eq $now.draft -and $now.versions[0].version -eq $first -and $now.versions[0].published_by -eq $names.manager) $now.versions[0]
    Test-That 'the name in the note is masked' ($now.versions[0].note -match 'Member IDs' -and $now.versions[0].note -notmatch 'Smith') $now.versions[0]
    $r = Invoke-Site 'site/rules/publish' @{ rules = $start.current; based_on = $original; note = 'based on old rules' } $second
    Test-That 'a draft from older rules cannot overwrite it' ($r.Status -eq 409) $r

    Write-Host 'Loosening a rule'
    $loose = Copy-Rules $now.current
    $loose | Add-Member off @('PERSON') -Force
    $r = Invoke-Site 'site/rules/test' @{ rules = $loose } $manager
    Test-That 'the test shows what is missed' ($r.Data.report.draft.missed -gt 0 -and $r.Data.changes[0].loosens) $r.Data.changes
    $body = @{ rules = $loose; based_on = $first; note = 'switching names off' }
    Test-That 'publishing needs a confirmation' ((Invoke-Site 'site/rules/publish' $body $manager).Status -eq 409)
    $body.accept_misses = $true
    $r = Invoke-Site 'site/rules/publish' $body $manager
    Test-That 'and works with one' ($r.Status -eq 200) $r
    Test-That 'names are no longer masked' ((Send-Check 'Patient John Smith').action -eq 'allow')
    Test-That 'but old placeholders still cannot be written back' ((Send-Check '{"new_string":"name = <PERSON>"}' 'PreToolUse').action -eq 'block')

    Write-Host 'Going back'
    $old = (Invoke-Site "site/rules/versions/$original" $null $manager).Data
    $r = Invoke-Site 'site/rules/publish' @{ rules = $old; based_on = $r.Data.version; note = 'back to the first rules' } $manager
    Test-That 'an old version can be published again' ($r.Status -eq 200) $r
    Test-That 'names are masked again' ((Send-Check 'Patient John Smith').masked_content -eq 'Patient <PERSON>')
    Test-That 'and the dropped type is still guarded' ((Send-Check '{"new_string":"<MEMBER_ID>"}' 'PreToolUse').action -eq 'block')
    Test-That 'an unknown version is not found' ((Invoke-Site 'site/rules/versions/nope' $null $manager).Status -eq 404)

    Write-Host 'Try an image'
    Add-Type -AssemblyName System.Drawing
    function New-Image([string]$Text) {
        $bitmap = New-Object Drawing.Bitmap 900, 120
        $canvas = [Drawing.Graphics]::FromImage($bitmap); $canvas.Clear('White')
        $canvas.DrawString($Text, (New-Object Drawing.Font 'Arial', 18), [Drawing.Brushes]::Black, 20, 40)
        $stream = New-Object IO.MemoryStream; $bitmap.Save($stream, [Drawing.Imaging.ImageFormat]::Png)
        return , $stream.ToArray()
    }
    function Get-Black([byte[]]$Bytes) {
        $bitmap = New-Object Drawing.Bitmap (New-Object IO.MemoryStream (, $Bytes))
        $n = 0; for ($x = 0; $x -lt $bitmap.Width; $x += 4) { for ($y = 0; $y -lt $bitmap.Height; $y += 4) { $p = $bitmap.GetPixel($x, $y); if ($p.R + $p.G + $p.B -lt 30) { $n++ } } }
        return $n
    }
    $image = New-Image 'Patient John Smith was seen today'
    $r = Invoke-Site 'site/rules/try-image' @{ image = [Convert]::ToBase64String($image) } $manager
    Test-That 'a name is blacked out' ($r.Status -eq 200 -and (Get-Black ([Convert]::FromBase64String($r.Data.image))) -gt (Get-Black $image) + 100) $r.Status
    Test-That 'a file that is not an image is refused' ((Invoke-Site 'site/rules/try-image' @{ image = [Convert]::ToBase64String([byte[]](1..50)) } $manager).Status -eq 400)
    Test-That 'a broken image is refused' ((Invoke-Site 'site/rules/try-image' @{ image = [Convert]::ToBase64String($image[0..60]) } $manager).Status -eq 400)

    Write-Host 'Examples'
    Test-That 'a part that is not in the text is refused' ((Invoke-Site 'site/rules/examples' @{ text = 'Call Ann'; must_mask = @('Bob') } $manager).Status -eq 400)
    $r = Invoke-Site 'site/rules/examples' @{ text = "Example $id for Ann Lee"; must_mask = @('Ann Lee') } $manager
    $added = @($r.Data | Where-Object { $_.text -match $id })
    Test-That 'an example can be added' ($added.Count -eq 1 -and $added[0].must_mask -contains 'Ann Lee') $r.Status
    $r = Invoke-Site "site/rules/examples/$($added[0].id)/remove" @{} $manager
    Test-That 'and removed' (@($r.Data | Where-Object { $_.text -match $id }).Count -eq 0) $r.Status

    Write-Host 'Audit trail'
    $audit = (Invoke-Site 'site/audit' @{} $administrator).Data.rows | Where-Object { $_.actor -eq $names.manager }
    foreach ($expected in @('rules_published', 3), @('example_added', 1), @('example_removed', 1)) {
        Test-That "has $($expected[0])" (@($audit | Where-Object { $_.action -eq $expected[0] }).Count -ge $expected[1]) $audit
    }
    $published = $audit | Where-Object { $_.action -eq 'rules_published' }
    Test-That 'records the loosening and the misses' ("$($published.detail)" -match 'loosening=1 missed=[1-9]' -and "$($published.detail)" -notmatch 'Smith') $published

    Write-Host 'Roles'
    $null = Invoke-Server set-site-roles $names.investigator investigator rule-manager
    Test-That 'changing roles ends the session' ((Invoke-Site 'site/me' $null $investigator).Status -eq 401)
} finally {
    foreach ($key in 'manager', 'second', 'investigator', 'administrator') { $null = Invoke-Server disable-site-user $names[$key] }
    $null = Invoke-Server disable-user $names.plugin
    Pop-Location
}
if ($script:failed) { Write-Host "$script:failed failed" -ForegroundColor Red; exit 1 }
Write-Host 'All passed' -ForegroundColor Green
