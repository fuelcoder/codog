param(
    [string]$Arch = ""
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DesktopDir = Resolve-Path (Join-Path $ScriptDir "..")
$RepoRoot = Resolve-Path (Join-Path $DesktopDir "..")
$VersionInfo = Get-Content (Join-Path $RepoRoot "VERSION.json") -Raw | ConvertFrom-Json
$Display = $VersionInfo.display

if ([string]::IsNullOrWhiteSpace($Arch)) {
    if ($env:RUNNER_ARCH -eq "ARM64" -or $env:PROCESSOR_ARCHITECTURE -eq "ARM64" -or $env:PROCESSOR_ARCHITEW6432 -eq "ARM64") {
        $Arch = "arm64"
    } else {
        $Arch = "x64"
    }
}
$Arch = $Arch.ToLower()
$OutName = "codog-$Display-windows-$Arch.exe"

Set-Location $DesktopDir
if ($Arch -eq "arm64") {
    $env:UV_PYTHON_PREFERENCE = "only-managed"
    Write-Host "==> Syncing dependencies with uv (Windows ARM64)..."
    uv sync --python cpython-3.12-windows-aarch64-none --extra dev
} else {
    Write-Host "==> Syncing dependencies with uv (Windows $Arch)..."
    uv sync --python 3.12 --extra dev
}

$PyMachine = (uv run python -c "import platform; print(platform.machine())").Trim()
Write-Host "==> Python machine: $PyMachine"
if ($Arch -eq "arm64" -and $PyMachine.ToLower() -ne "arm64") {
    throw "Expected native ARM64 Python on Windows ARM64, but got: $PyMachine"
}

Write-Host "==> Building Windows $OutName..."
uv run pyinstaller --noconfirm --clean packaging/codog.spec

$SrcExe = Join-Path $DesktopDir "dist\codog.exe"
$DstExe = Join-Path $DesktopDir "dist\$OutName"
Copy-Item -Force $SrcExe $DstExe

Write-Host "==> Build complete: $DstExe"
