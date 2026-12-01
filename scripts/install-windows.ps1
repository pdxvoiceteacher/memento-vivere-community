[CmdletBinding()]
param([switch]$InstallDependencies)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$pythonPath = Join-Path $repoRoot '.venv\Scripts\python.exe'
if (-not $InstallDependencies) {
    Write-Output 'No changes made. To create .venv and install host dependencies, explicitly run with -InstallDependencies.'
    exit 0
}
if (Test-Path -LiteralPath (Join-Path $repoRoot '.venv')) {
    throw 'Existing .venv preserved. Review it before installing or updating dependencies manually.'
}
Push-Location -LiteralPath $repoRoot
try {
    & py -3.12 -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Python 3.12 environment creation failed; partial environment retained.' }
    & $pythonPath -m pip install --disable-pip-version-check -r requirements-host.txt
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed; environment retained for inspection.' }
    Write-Output 'Dependencies installed. No qualification, state creation, host, or tunnel was started. Follow HOST_RUN.md next.'
} finally { Pop-Location }
