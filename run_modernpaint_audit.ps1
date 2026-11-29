# Ensure PowerShell allows local script execution for this session and activate the venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
Set-Location "C:\Users\ADMIN\Documents\TIRtcp"
& ".\.venv\Scripts\Activate.ps1"

$TargetExe    = "C:\Users\ADMIN\Downloads\vpro_secret\ModernPaint.exe"
$EngagementId = "ENG-2026-MODERNPAINT"
$Compliance   = "bfsi"          # Switch to "general" if non-BFSI scope
$CaptureSecs  = 25
$OutputRoot   = ".\reports"
$CaptureDir   = Join-Path $OutputRoot "capture_$EngagementId"

New-Item -ItemType Directory -Path $CaptureDir -Force | Out-Null

# 1. Optional: Capture outbound HTTP/HTTPS flows via scoped local MITM proxy (25s)
Write-Host "[1/3] Running scoped MITM proxy capture against ModernPaint.exe..." -ForegroundColor Cyan
.\scripts\proxy_mitm_capture.ps1 `
    -TargetExe $TargetExe `
    -ProxyPort 8080 `
    -DurationSeconds $CaptureSecs `
    -OutDir (Join-Path $CaptureDir "mitm")

# 2. Run automated 4-phase Dynamic + Frida + Static assessment
Write-Host "[2/3] Running TIRtcp 4-phase dynamic & static assessment..." -ForegroundColor Cyan
.\scripts\assess_target.ps1 `
    -Target $TargetExe `
    -Compliance $Compliance `
    -DynamicCapture `
    -FridaHook `
    -CaptureSeconds $CaptureSecs `
    -Authorized `
    -EngagementId $EngagementId `
    -OutputDir $OutputRoot

# 3. Export CycloneDX 1.5 SBOM & PDF deliverables directly from the unified analyzer
Write-Host "[3/3] Generating CycloneDX 1.5 SBOM & PDF executive report..." -ForegroundColor Cyan
$ExtraArgs = @()
if (Test-Path (Join-Path $CaptureDir "host_evidence.json")) { $ExtraArgs += @("--evidence", (Join-Path $CaptureDir "host_evidence.json")) }
if (Test-Path (Join-Path $CaptureDir "capture.pcapng"))     { $ExtraArgs += @("--pcap", (Join-Path $CaptureDir "capture.pcapng")) }
if (Test-Path (Join-Path $CaptureDir "state_diff.json"))    { $ExtraArgs += @("--state-diff", (Join-Path $CaptureDir "state_diff.json")) }
if (Test-Path (Join-Path $CaptureDir "runtime_hooks.json")) { $ExtraArgs += @("--runtime-hooks", (Join-Path $CaptureDir "runtime_hooks.json")) }

python -m analyzer.tirtcp `
    --target $TargetExe `
    --compliance $Compliance `
    --engagement-id $EngagementId `
    --authorized `
    --no-active-probe `
    --sbom `
    --pdf `
    --output $OutputRoot `
    @ExtraArgs

Write-Host "`n[+] Assessment complete! Generated deliverables in: $(Resolve-Path $OutputRoot)" -ForegroundColor Green
Get-ChildItem -Path $OutputRoot -Filter "*ModernPaint*" | Select-Object Name, Length, LastWriteTime