$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DesktopDir = Resolve-Path (Join-Path $ScriptDir "..")
$RepoRoot = Resolve-Path (Join-Path $DesktopDir "..")
$VersionInfo = Get-Content (Join-Path $RepoRoot "VERSION.json") -Raw | ConvertFrom-Json
$Display = $VersionInfo.display

$ArchRaw = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLower()
if ($ArchRaw -eq "arm64") {
    $Arch = "arm64"
} else {
    $Arch = "x64"
}
$OutName = "codog-$Display-windows-$Arch.exe"

Set-Location $DesktopDir
Write-Host "==> Syncing dependencies with uv (Windows $Arch)..."
uv sync --python 3.12 --extra dev
uv run python -c "import platform; print('==> Python machine:', platform.machine())"

Write-Host "==> Building Windows $OutName..."
uv run pyinstaller --noconfirm --clean packaging/codog.spec

$SrcExe = Join-Path $DesktopDir "dist\codog.exe"
$DstExe = Join-Path $DesktopDir "dist\$OutName"
Copy-Item -Force $SrcExe $DstExe

Write-Host "==> Build complete: $DstExe"
