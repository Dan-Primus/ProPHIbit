# End-to-end test of the website's sign-in, roles and audit trail. Made-up data only.
# Run it on the server's own PC, against the test server (docker compose --profile test up -d --build api-test).
# It creates temporary accounts, adds log entries,
# and disables the accounts when it finishes.
param([string]$Url = 'http://127.0.0.1:5081', [string]$Service = 'api-test')
$script:failed = 0
$id = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$names = @{ viewer = "test-viewer-$id"; investigator = "test-investigator-$id"; administrator = "test-administrator-$id"; plugin = "test-plugin-$id"; marker = "test-marker-$id" }

function Invoke-Server { docker compose --profile test exec -T $Service dotnet ProPHIbit.Server.dll @args }

function Test-That([string]$Name, [bool]$Ok, $Detail) {
    if ($Ok) { Write-Host "  ok    $Name" -ForegroundColor Green }
    else { $script:failed++; Write-Host "  FAIL  $Name  $($Detail | ConvertTo-Json -Compress -Depth 5)" -ForegroundColor Red }
}

function Invoke-Site([string]$Path, $Body, $Session, [hashtable]$Headers = @{ 'X-ProPHIbit' = '1' }) {
    $request = @{ Uri = "$Url/$Path"; Method = 'GET'; UseBasicParsing = $true; TimeoutSec = 30; Headers = $Headers }
    if ($Session) { $request.WebSession = $Session }
    if ($null -ne $Body) {
        $request.Method = 'POST'; $request.ContentType = 'application/json; charset=utf-8'
        $request.Body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Body -Compress))
    }
    try {
        $r = Invoke-WebRequest @request
        $data = $null
        if ($r.Content) { $data = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json }
        return @{ Status = [int]$r.StatusCode; Data = $data; Headers = $r.Headers }
    } catch {
        if (-not $_.Exception.Response) { throw }
        return @{ Status = [int]$_.Exception.Response.StatusCode }
    }
}

function Connect-Site([string]$Name, [string]$Password) {
    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $r = Invoke-Site 'site/sign-in' @{ name = $Name; password = $Password } $session
    return @{ Session = $session; Status = $r.Status; Headers = $r.Headers }
}

Push-Location $PSScriptRoot
$logOnly = [int](Invoke-RestMethod "$Url/mode").log_only
try {
    $null = Invoke-Server set-setting log_only 0
    $token = Invoke-Server add-user $names.plugin
    $passwords = @{}
    foreach ($role in 'viewer', 'investigator', 'administrator') { $passwords[$role] = Invoke-Server add-site-user $names[$role] $role }

    # A check to look at
    # Detection sometimes takes a random word for a name, so pick one it leaves alone. A separate user keeps the counts below exact.
    $markerToken = Invoke-Server add-user $names.marker
    foreach ($try in 1..30) {
        $word = "zebra$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
        $kept = foreach ($text in "$word Patient John Smith, phone 212-555-0147", "$word Patient John Smith") {
            (Invoke-Site 'v1/check' @{ event = 'UserPromptSubmit'; content = $text } $null @{ Authorization = "Bearer $markerToken" }).Data.masked_content.StartsWith("$word ")
        }
        if ($kept -notcontains $false) { break }
    }
    $check = Invoke-Site 'v1/check' @{ event = 'UserPromptSubmit'; content = "$word Patient John Smith, phone 212-555-0147" } $null @{ Authorization = "Bearer $token" }
    $checkId = $check.Data.check_id
    Test-That 'sample check was masked' ($check.Data.action -eq 'mask') $check

    Write-Host 'Without signing in'
    foreach ($path in 'site/me', 'site/log/users', 'site/log/machines', 'site/users', "site/log/checks/$checkId") { Test-That "$path is refused" ((Invoke-Site $path).Status -eq 401) }
    Test-That 'search is refused' ((Invoke-Site 'site/log/search' @{}).Status -eq 401)
    Test-That 'reveal is refused' ((Invoke-Site "site/log/checks/$checkId/reveal" @{ reason = 'a long enough reason' }).Status -eq 401)
    Test-That 'audit trail is refused' ((Invoke-Site 'site/audit' @{}).Status -eq 401)
    foreach ($path in 'site/release-notes', 'site/about') { Test-That "$path is refused" ((Invoke-Site $path).Status -eq 401) }
    Test-That 'a plugin token is refused' ((Invoke-Site 'site/me' $null $null @{ 'X-ProPHIbit' = '1'; Authorization = "Bearer $token" }).Status -eq 401)
    Test-That 'wrong password is refused' ((Connect-Site $names.viewer 'wrong').Status -eq 401)
    Test-That 'unknown name is refused' ((Connect-Site "nobody-$id" 'wrong').Status -eq 401)

    Write-Host 'Viewer'
    $viewer = Connect-Site $names.viewer $passwords.viewer
    Test-That 'signs in' ($viewer.Status -eq 200) $viewer.Status
    $cookie = "$($viewer.Headers['Set-Cookie'])"
    Test-That 'cookie is hidden from scripts and other sites' ($cookie -match 'httponly' -and $cookie -match 'samesite=strict')
    # A fresh session: PowerShell's sessions resend headers from earlier calls.
    $bare = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $bare.Cookies.Add($viewer.Session.Cookies.GetCookies($Url))
    Test-That 'a call without the page header is refused' ((Invoke-Site 'site/me' $null $bare @{}).Status -eq 400)
    $r = Invoke-Site 'site/log/search' @{ text = $word; user = $names.plugin } $viewer.Session
    Test-That 'finds the check' (@($r.Data.rows).Count -eq 1 -and $r.Data.rows[0].check_id -eq $checkId -and $r.Data.rows[0].found -eq 2) $r
    Test-That 'search shows no PHI' ($r.Data.rows[0].preview -and $r.Data.rows[0].preview -notmatch 'Smith|0147') $r
    Test-That 'responses are not stored by the browser' ("$($r.Headers['Cache-Control'])" -eq 'no-store')
    Test-That '% is an ordinary character' (@((Invoke-Site 'site/log/search' @{ text = "zebra%$($word.Substring(9))" } $viewer.Session).Data.rows).Count -eq 0)
    $r = Invoke-Site "site/log/checks/$checkId" $null $viewer.Session
    Test-That 'opens the check, masked' ($r.Status -eq 200 -and $r.Data.masked_content -match '<PERSON>' -and $r.Data.masked_content -notmatch 'Smith|0147') $r
    Test-That 'cannot reveal' ((Invoke-Site "site/log/checks/$checkId/reveal" @{ reason = 'a long enough reason' } $viewer.Session).Status -eq 403)
    Test-That 'cannot read the audit trail' ((Invoke-Site 'site/audit' @{} $viewer.Session).Status -eq 403)

    Write-Host 'Release notes and About'
    $commits = @((Invoke-Site 'site/release-notes' $null $viewer.Session).Data.commits)
    Test-That 'release notes match the repository' ($commits.Count -ge 1 -and $commits[0].title -eq (git log -1 --format=%s) -and $commits.Count -eq [Math]::Min(500, [int](git rev-list --count HEAD))) $commits[0]
    Test-That 'and leave out credits' (-not ($commits.text -match 'Co-Authored-By'))
    $about = (Invoke-Site 'site/about' $null $viewer.Session).Data
    Test-That 'every main part has a version' (@($about.parts).Count -eq 5 -and @($about.parts | Where-Object { -not $_.version }).Count -eq 0) $about.parts.name
    $client = $about.parts[0].parts | Where-Object { $_.name -eq 'Microsoft.Data.SqlClient' }
    Test-That 'dependencies are nested' ($client.version -and @($client.parts).Count -gt 0) $client
    $spacy = $about.parts[1].parts | Where-Object { $_.name -eq 'spacy' }
    Test-That 'and so are Presidio''s' ($spacy.version -and ($spacy.parts.name -contains 'thinc')) $spacy.name

    Write-Host 'Investigator'
    $investigator = Connect-Site $names.investigator $passwords.investigator
    Test-That 'needs a reason' ((Invoke-Site "site/log/checks/$checkId/reveal" @{ reason = '   short   ' } $investigator.Session).Status -eq 400)
    $r = Invoke-Site "site/log/checks/$checkId/reveal" @{ reason = 'Complaint about patient John Smith' } $investigator.Session
    Test-That 'reveals the original' ($r.Data.content -eq "$word Patient John Smith, phone 212-555-0147") $r.Status
    Test-That 'an unknown check is not found' ((Invoke-Site "site/log/checks/$([Guid]::NewGuid())/reveal" @{ reason = 'a long enough reason' } $investigator.Session).Status -eq 404)
    Test-That 'cannot read the audit trail' ((Invoke-Site 'site/audit' @{} $investigator.Session).Status -eq 403)

    Write-Host 'Log only'
    $null = Invoke-Server set-setting log_only 1
    $r = Invoke-Site 'v1/check' @{ event = 'UserPromptSubmit'; content = "$word Patient John Smith" } $null @{ Authorization = "Bearer $token" }
    $null = Invoke-Server set-setting log_only 0
    $r = Invoke-Site "site/log/checks/$($r.Data.check_id)" $null $viewer.Session
    Test-That 'the log says it would be masked, without PHI' ($r.Data.action -eq 'would_mask' -and $r.Data.log_only -and $r.Data.masked_content -notmatch 'Smith') $r
    $r = Invoke-Site 'site/log/search' @{ action = 'would_mask'; text = $word; user = $names.plugin } $viewer.Session
    Test-That 'and can be filtered' (@($r.Data.rows).Count -eq 1) $r

    Write-Host 'Dashboard'
    $now = [DateTime]::UtcNow
    $edges = @($now.AddDays(-1).ToString('o'), $now.AddMinutes(-30).ToString('o'), $now.AddMinutes(5).ToString('o'))
    Test-That 'is refused without signing in' ((Invoke-Site 'site/dashboard' @{ edges = $edges }).Status -eq 401)
    $r = Invoke-Site 'site/dashboard' @{ edges = $edges } $viewer.Session
    Test-That 'a viewer sees totals' ($r.Status -eq 200 -and $r.Data.data.bars -and $r.Data.cutoffs.PERSON -and $r.Data.detecting) $r
    Test-That 'it holds no text from checks' (($r.Data | ConvertTo-Json -Depth 8) -notmatch "$word|Patient John|<PERSON>")
    Test-That 'a viewer cannot pick a person' ((Invoke-Site 'site/dashboard' @{ edges = $edges; user = $names.plugin } $viewer.Session).Status -eq 403)
    $r = (Invoke-Site 'site/dashboard' @{ edges = $edges; user = $names.plugin } $investigator.Session).Data.data
    # This run made one masked check and one in log-only mode: two names and a phone number.
    $recent = @{}; $r.bars | Where-Object { $_.bar -eq 1 } | ForEach-Object { $recent[$_.action] = $_.count }
    Test-That 'checks are counted in the right bar' ($recent.masked -eq 1 -and $recent.would_mask -eq 1 -and @($r.bars | Where-Object { $_.bar -eq 0 }).Count -eq 0) $r
    Test-That 'findings are counted by type' (($r.types | Where-Object { $_.name -eq 'PERSON' }).count -eq 2 -and ($r.types | Where-Object { $_.name -eq 'PHONE_NUMBER' }).count -eq 1) $r
    Test-That 'checks are counted by source' (($r.sources | Where-Object { $_.name -eq 'UserPromptSubmit' }).count -eq 2 -and $r.typical_ms -gt 0) $r
    foreach ($bad in @(, $edges[0]), @($edges[1], $edges[0]), @(1..101 | ForEach-Object { $now.AddMinutes($_).ToString('o') })) {
        Test-That 'a bad period is refused' ((Invoke-Site 'site/dashboard' @{ edges = @($bad) } $viewer.Session).Status -eq 400)
    }

    Write-Host 'Computers'
    foreach ($pc in "PC-A-$id", "PC-B-$id") { $null = Invoke-Site 'v1/check' @{ event = 'PreToolUse'; content = "computer$id"; machine = $pc } $null @{ Authorization = "Bearer $token" } }
    $listed = @((Invoke-Site 'site/log/machines' $null $viewer.Session).Data | ForEach-Object { $_ })
    Test-That 'are listed' ($listed -contains "PC-A-$id" -and $listed -contains "PC-B-$id") $listed
    $r = Invoke-Site 'site/log/search' @{ text = "computer$id"; machine = "PC-A-$id" } $viewer.Session
    Test-That 'can be filtered' (@($r.Data.rows).Count -eq 1 -and $r.Data.rows[0].machine -eq "PC-A-$id") $r
    Test-That 'a name that is too long is refused' ((Invoke-Site 'site/log/search' @{ machine = 'x' * 129 } $viewer.Session).Status -eq 400)

    Write-Host 'Paging'
    1..55 | ForEach-Object { $null = Invoke-Site 'v1/check' @{ event = 'PreToolUse'; content = "page$id $_" } $null @{ Authorization = "Bearer $token" } }
    $first = Invoke-Site 'site/log/search' @{ text = "page$id" } $viewer.Session
    $last = $first.Data.rows[-1]
    $second = Invoke-Site 'site/log/search' @{ text = "page$id"; before_at = $last.at; before_id = $last.check_id } $viewer.Session
    $all = @($first.Data.rows) + @($second.Data.rows) | ForEach-Object { $_.check_id } | Sort-Object -Unique
    Test-That 'older pages skip and repeat nothing' (@($first.Data.rows).Count -eq 50 -and $first.Data.has_more -and @($second.Data.rows).Count -eq 5 -and $all.Count -eq 55) @(@($first.Data.rows).Count, @($second.Data.rows).Count, $all.Count)

    Write-Host 'Administrator'
    $admin = Connect-Site $names.administrator $passwords.administrator
    Test-That 'cannot search the log' ((Invoke-Site 'site/log/search' @{} $admin.Session).Status -eq 403)
    Test-That 'cannot see the dashboard' ((Invoke-Site 'site/dashboard' @{ edges = $edges } $admin.Session).Status -eq 403)
    Test-That 'cannot open a check' ((Invoke-Site "site/log/checks/$checkId" $null $admin.Session).Status -eq 403)
    $audit = (Invoke-Site 'site/audit' @{} $admin.Session).Data.rows
    foreach ($expected in @($names.viewer, 'sign_in_failed'), @($names.viewer, 'signed_in'), @($names.viewer, 'log_searched'), @($names.viewer, 'record_opened'), @($names.viewer, 'dashboard_viewed'), @($names.investigator, 'original_revealed')) {
        Test-That "audit trail has $($expected[1])" (@($audit | Where-Object { $_.actor -eq $expected[0] -and $_.action -eq $expected[1] }).Count -ge 1)
    }
    $reveal = $audit | Where-Object { $_.actor -eq $names.investigator -and $_.action -eq 'original_revealed' }
    Test-That 'the reason is recorded, with the name masked' ($reveal.detail -match $checkId -and $reveal.detail -match 'Complaint' -and $reveal.detail -notmatch 'Smith') $reveal

    Write-Host 'Managing users'
    $made = "test-made-$id"; $madeToken = "test-token-$id"; $adminToken = "test-admin-token-$id"
    function Send-Users([string]$Path, $Body) { Invoke-Site "site/users/$Path" $Body $admin.Session }
    function Test-Token([string]$Value) { (Invoke-Site 'v1/check' @{ event = 'PreToolUse'; content = 'hello' } $null @{ Authorization = "Bearer $Value" }).Status }
    foreach ($other in $viewer, $investigator) {
        Test-That 'other roles cannot see users' ((Invoke-Site 'site/users' $null $other.Session).Status -eq 403)
        Test-That 'other roles cannot add users' ((Invoke-Site 'site/users/accounts' @{ name = $made; roles = @('administrator') } $other.Session).Status -eq 403)
    }
    $r = Invoke-Site 'site/users' $null $admin.Session
    Test-That 'an administrator sees accounts and tokens' (@($r.Data.accounts | Where-Object { $_.name -eq $names.viewer }).Count -eq 1 -and @($r.Data.tokens | Where-Object { $_.name -eq $names.plugin }).Count -eq 1)
    Test-That 'the list holds no hashes' (($r.Data | ConvertTo-Json -Depth 5) -notmatch 'hash|stamp')
    $first = Send-Users 'accounts' @{ name = $made; roles = @('viewer') }
    $person = Connect-Site $made $first.Data.secret
    Test-That 'a new account can sign in' ($first.Status -eq 200 -and $person.Status -eq 200) @($first.Status, $person.Status)
    Test-That 'a name that is taken is refused' ((Send-Users 'accounts' @{ name = $made.ToUpper(); roles = @('viewer') }).Status -eq 409)
    Test-That 'an unknown role is refused' ((Send-Users 'accounts' @{ name = "$made-2"; roles = @('owner') }).Status -eq 400)
    Test-That 'no role is refused' ((Send-Users 'accounts' @{ name = "$made-2"; roles = @() }).Status -eq 400)
    Test-That 'a name that could imitate audit details is refused' ((Send-Users 'accounts' @{ name = "$made roles=administrator"; roles = @('viewer') }).Status -eq 400)
    Test-That 'roles can be changed' ((Send-Users 'accounts/roles' @{ name = $made; roles = @('rule-manager') }).Status -eq 204)
    Test-That 'which ends their session' ((Invoke-Site 'site/me' $null $person.Session).Status -eq 401)
    Test-That 'an account can be disabled' ((Send-Users 'accounts/disable' @{ name = $made }).Status -eq 204)
    $second = Send-Users 'accounts/password' @{ name = $made }
    $person = Connect-Site $made $second.Data.secret
    $who = (Invoke-Site 'site/me' $null $person.Session).Data
    Test-That 'a new password switches it back on with its roles' ($second.Data.secret -ne $first.Data.secret -and "$($who.roles)" -eq 'rule-manager') $who
    foreach ($path in 'accounts/roles', 'accounts/password', 'accounts/disable') {
        Test-That "nobody can use $path on their own account" ((Send-Users $path @{ name = $names.administrator.ToUpper(); roles = @('investigator') }).Status -eq 400)
    }
    Test-That 'and their session still works' ((Invoke-Site 'site/me' $null $admin.Session).Status -eq 200)
    $one = (Send-Users 'tokens' @{ name = $madeToken }).Data.secret
    Test-That 'a new token works' ((Test-Token $one) -eq 200)
    Test-That 'a token is not replaced by accident' ((Send-Users 'tokens' @{ name = $madeToken }).Status -eq 409)
    $two = (Send-Users 'tokens' @{ name = $madeToken; replace = $true }).Data.secret
    Test-That 'a replaced token stops working' ((Test-Token $one) -eq 401 -and (Test-Token $two) -eq 200)
    Test-That 'a token can be disabled' ((Send-Users 'tokens/disable' @{ name = $madeToken }).Status -eq 204 -and (Test-Token $two) -eq 401)
    $null = Invoke-Server add-user $adminToken --admin
    Test-That 'a token that can change settings is not replaced here' ((Send-Users 'tokens' @{ name = $adminToken; replace = $true }).Status -eq 400)
    $audit = (Invoke-Site 'site/audit' @{} $admin.Session).Data.rows | Where-Object { $_.actor -eq $names.administrator }
    foreach ($expected in 'site_user_saved', 'site_user_disabled', 'user_token_issued', 'user_disabled') { Test-That "audit trail has $expected" (@($audit | Where-Object { $_.action -eq $expected }).Count -ge 1) }
    Test-That 'and holds no password or token' (-not (($audit | ConvertTo-Json) -match "$($first.Data.secret)|$($second.Data.secret)|$one|$two"))

    Write-Host 'Ending access'
    $copied = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $copied.Cookies.Add($viewer.Session.Cookies.GetCookies($Url))
    $null = Invoke-Site 'site/sign-out' @{} $viewer.Session
    Test-That 'a copied cookie stops working after sign-out' ((Invoke-Site 'site/me' $null $copied).Status -eq 401)
    $null = Invoke-Server disable-site-user $names.investigator
    Test-That 'a disabled account loses access at once' ((Invoke-Site 'site/me' $null $investigator.Session).Status -eq 401)
    Test-That 'a disabled account cannot sign in' ((Connect-Site $names.investigator $passwords.investigator).Status -eq 401)
    $statuses = 1..12 | ForEach-Object { (Connect-Site "nobody-$id" 'wrong').Status }
    Test-That 'repeated sign-in attempts are cut off' ($statuses -contains 429) $statuses
} finally {
    $null = Invoke-Server set-setting log_only $logOnly
    foreach ($role in 'viewer', 'investigator', 'administrator') { $null = Invoke-Server disable-site-user $names[$role] }
    $null = Invoke-Server disable-user $names.plugin
    $null = Invoke-Server disable-user $names.marker
    $null = Invoke-Server disable-site-user "test-made-$id"
    foreach ($name in "test-token-$id", "test-admin-token-$id") { $null = Invoke-Server disable-user $name }
    Pop-Location
}
if ($script:failed) { Write-Host "$script:failed failed" -ForegroundColor Red; exit 1 }
Write-Host 'All passed' -ForegroundColor Green
