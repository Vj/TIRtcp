<#
.SYNOPSIS
    Build consolidated standalone Windows executables for TIRtcp v1.0.0 and tirtcp-collector via PyInstaller specs.
#>
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$pyExe = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $pyExe)) { $pyExe = "python" }

$ReleaseDir = Join-Path $RepoRoot "dist\TIRtcp_win64"
Remove-Item -Recurse -Force $ReleaseDir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $ReleaseDir -Force | Out-Null

Write-Host "[1/4] Building standalone tirtcp-collector.exe (via tirtcp-collector.spec)..." -ForegroundColor Cyan
& $pyExe -m PyInstaller --noconfirm --clean --distpath $ReleaseDir tirtcp-collector.spec

Write-Host "[2/4] Building standalone tirtcp.exe (via tirtcp.spec)..." -ForegroundColor Cyan
& $pyExe -m PyInstaller --noconfirm --clean --distpath $ReleaseDir tirtcp.spec

Write-Host "[3/4] Copying configuration baselines..." -ForegroundColor Cyan
Copy-Item -Recurse -Force .\config (Join-Path $ReleaseDir "config")

Write-Host "[4/4] Generating SHA256SUMS.txt..." -ForegroundColor Cyan
Get-ChildItem -Path $ReleaseDir -File | ForEach-Object {
    $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLower()
    "$hash  $($_.Name)"
} | Set-Content -Path (Join-Path $ReleaseDir "SHA256SUMS.txt") -Encoding ASCII

Write-Host "`n[+] Portable release bundle ready at: $ReleaseDir" -ForegroundColor Green
