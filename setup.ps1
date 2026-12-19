# Creates .env with random lab secrets. On an existing one, only adds missing database login passwords and changes nothing else:
# losing PROPHIBIT_DATA_KEY makes every stored original unreadable.
$path = Join-Path $PSScriptRoot '.env'

function New-Secret([int]$Bytes) {
    $buffer = New-Object byte[] $Bytes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buffer); $rng.Dispose()
    return [Convert]::ToBase64String($buffer)
}
function New-Password { 'Pb1-' + ((New-Secret 24) -replace '[^A-Za-z0-9]', '') }

if (Test-Path $path) {
    $existing = [IO.File]::ReadAllText($path)
    $missing = @('PROPHIBIT_DB_PASSWORD', 'PROPHIBIT_READER_PASSWORD' | Where-Object { $existing -notmatch "(?m)^$_=" })
    if (-not $missing) { Write-Host '.env already exists. Nothing changed.'; exit 0 }
    $start = if ($existing.EndsWith("`n")) { '' } else { "`n" }
    [IO.File]::AppendAllText($path, $start + (-join ($missing | ForEach-Object { "$_=$(New-Password)`n" })))
    Write-Host "Added to .env: $($missing -join ', ')"
    exit 0
}

[IO.File]::WriteAllText($path, "MSSQL_SA_PASSWORD=$(New-Password)`nPROPHIBIT_DB_PASSWORD=$(New-Password)`nPROPHIBIT_READER_PASSWORD=$(New-Password)`nPROPHIBIT_DATA_KEY=$(New-Secret 32)`nACCEPT_EULA=`n")
Write-Host 'Created .env. Keep a safe copy of PROPHIBIT_DATA_KEY.'
Write-Host 'Read the SQL Server licence, then set ACCEPT_EULA=Y in .env: https://go.microsoft.com/fwlink/?linkid=857698'
