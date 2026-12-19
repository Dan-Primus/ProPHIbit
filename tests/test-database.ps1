# Checks what the server's and the read-only database logins can and can't do. Made-up data only.
# Run it on the server's own PC, against the test server's database:
#   docker compose --profile test up -d --build api-test
param([string]$Database = 'ProPHIbitTest')
$script:failed = 0
$root = Split-Path $PSScriptRoot
$settings = @{}
foreach ($line in [IO.File]::ReadAllLines((Join-Path $root '.env'))) {
    $name, $value = $line -split '=', 2
    $settings[$name] = $value
}
$passwords = @{ prophibit_app = $settings.PROPHIBIT_DB_PASSWORD; prophibit_reader = $settings.PROPHIBIT_READER_PASSWORD }

function Invoke-Sql([string]$Login, [string]$Sql) {
    $env:SQLCMDPASSWORD = $passwords[$Login]
    try {
        $output = "SET NOCOUNT ON;`n$Sql`nGO`n" | docker compose --project-directory $root exec -T -e SQLCMDPASSWORD sql /opt/mssql-tools18/bin/sqlcmd -C -b -S localhost -U $Login -d $Database -h -1 -W
        return @{ Ok = $LASTEXITCODE -eq 0; Text = ($output -join "`n").Trim() }
    } finally { Remove-Item Env:SQLCMDPASSWORD }
}
function Test-That([string]$Name, [bool]$Ok, $Detail) {
    if ($Ok) { Write-Host "  ok    $Name" -ForegroundColor Green }
    else { $script:failed++; Write-Host "  FAIL  $Name  $Detail" -ForegroundColor Red }
}
function Test-Allowed([string]$Login, [string]$Name, [string]$Sql) {
    $r = Invoke-Sql $Login $Sql
    Test-That "can $Name" $r.Ok $r.Text
}
function Test-Denied([string]$Login, [string]$Name, [string]$Sql) {
    $r = Invoke-Sql $Login $Sql
    Test-That "cannot $Name" (-not $r.Ok -and $r.Text -match 'permission') $r.Text
}

Write-Host 'Server login'
Test-Allowed prophibit_app 'change the main tables' 'UPDATE TOP (0) dbo.Settings SET Value = Value; DELETE TOP (0) FROM dbo.Checks;'
Test-Allowed prophibit_app 'add audit entries' "INSERT audit.Entries (Actor, Action, Detail) VALUES ('test-database', 'test', 'recent');"
Test-Denied prophibit_app 'change audit entries' 'UPDATE TOP (0) audit.Entries SET Detail = Detail;'
Test-Denied prophibit_app 'delete audit entries' 'DELETE TOP (0) FROM audit.Entries;'
Test-Denied prophibit_app 'empty the audit table' 'TRUNCATE TABLE audit.Entries;'
Test-Denied prophibit_app 'change the audit table' 'ALTER TABLE audit.Entries ADD Extra int NULL;'
Test-Denied prophibit_app 'change the purge procedure' "EXEC ('ALTER PROCEDURE audit.PurgeExpired AS SELECT 1;');"

Write-Host 'Purge'
$count = "SELECT CONCAT(SUM(IIF(Detail = 'expired', 1, 0)), ' ', SUM(IIF(Detail = 'recent', 1, 0))) FROM audit.Entries WHERE Actor = 'test-database';"
$null = Invoke-Sql prophibit_app "INSERT audit.Entries (At, Actor, Action, Detail) VALUES ('2001-01-01', 'test-database', 'test', 'expired');"
$before = (Invoke-Sql prophibit_app $count).Text -split ' '
Test-Allowed prophibit_app 'purge expired audit entries' 'EXEC audit.PurgeExpired;'
$after = (Invoke-Sql prophibit_app $count).Text -split ' '
Test-That 'removes only expired entries' ($before[0] -eq '1' -and $after[0] -eq '0' -and [int]$after[1] -ge 1 -and $after[1] -eq $before[1]) "before: $before, after: $after"

Write-Host 'Read-only login'
Test-Allowed prophibit_reader 'read both schemas' 'SELECT COUNT(*) FROM dbo.Checks; SELECT COUNT(*) FROM audit.Entries;'
Test-Denied prophibit_reader 'change the main tables' 'UPDATE TOP (0) dbo.Settings SET Value = Value;'
Test-Denied prophibit_reader 'add audit entries' "INSERT audit.Entries (Actor, Action, Detail) VALUES ('test-database', 'test', 'reader');"
Test-Denied prophibit_reader 'delete audit entries' 'DELETE TOP (0) FROM audit.Entries;'
Test-Denied prophibit_reader 'run the purge' 'EXEC audit.PurgeExpired;'

if ($script:failed) { Write-Host "$script:failed failed." -ForegroundColor Red; exit 1 }
Write-Host 'All passed.' -ForegroundColor Green
