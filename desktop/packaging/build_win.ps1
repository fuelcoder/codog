$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DesktopDir = Resolve-Path (Join-Path $ScriptDir "..")

Set-Location $DesktopDir
Write-Host "==> Syncing dependencies with uv..."
uv sync --python 3.12 --extra dev

Write-Host "==> Building Windows codog.exe..."
uv run pyinstaller --noconfirm --clean packaging/codog.spec

Write-Host "==> Build complete: $DesktopDir\dist\codog.exe"
