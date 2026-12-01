[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Config,
    [Parameter(Mandatory=$true)][string]$StateDirectory,
    [switch]$StartHost
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$pythonPath = Join-Path $repoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonPath)) { throw 'Approved .venv is required. See README.md.' }
$configPath = (Resolve-Path -LiteralPath $Config).Path
$statePath = [System.IO.Path]::GetFullPath($StateDirectory)
Push-Location -LiteralPath $repoRoot
try {
    & $pythonPath -I -B memento_host.py --config $configPath --check-config
    if ($LASTEXITCODE -ne 0) { throw 'Configuration validation blocked. No host started.' }
    if (-not $StartHost) {
        Write-Output 'Configuration checked only. Launch requires native qualification and explicit -StartHost. No listener started.'
        exit 0
    }
    & $pythonPath -I -B memento_host.py --config $configPath --state-dir $statePath --editor-port 8768 --mcp-port 8769
    exit $LASTEXITCODE
} finally { Pop-Location }
