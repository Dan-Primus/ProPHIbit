# Creates .env with random lab secrets. Never overwrites an existing one:
# losing PROPHIBIT_DATA_KEY makes every stored original unreadable.
$path = Join-Path $PSScriptRoot '.env'
if (Test-Path $path) { Write-Host '.env already exists. Nothing changed.'; exit 0 }

function New-Secret([int]$Bytes) {
    $buffer = New-Object byte[] $Bytes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buffer); $rng.Dispose()
    return [Convert]::ToBase64String($buffer)
}
$password = 'Pb1-' + ((New-Secret 24) -replace '[^A-Za-z0-9]', '')
[IO.File]::WriteAllText($path, "MSSQL_SA_PASSWORD=$password`nPROPHIBIT_DATA_KEY=$(New-Secret 32)`nACCEPT_EULA=`n")
Write-Host 'Created .env. Keep a safe copy of PROPHIBIT_DATA_KEY.'
Write-Host 'Read the SQL Server licence, then set ACCEPT_EULA=Y in .env: https://go.microsoft.com/fwlink/?linkid=857698'
