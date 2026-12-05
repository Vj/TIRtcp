<#
.SYNOPSIS
    TIRtcp Windows Deployment, Database Backup, Recovery & Self-Check Utility (M45 - v4.5.0)
.EXAMPLE
    .\scripts\deploy_and_recover.ps1 -Action VerifyInstall
    .\scripts\deploy_and_recover.ps1 -Action Backup -DbPath reports\tirtcp_history.db -BackupDir backups
#>
param(
    [ValidateSet("VerifyInstall", "Backup", "Recover", "SelfCheck")]
    [string]$Action = "VerifyInstall",
    [string]$DbPath = "reports\tirnet_tirad\tirtcp_history.db",
    [string]$BackupDir = "backups",
    [string]$BackupFile = "",
    [string]$HmacKey = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Split-Path -Parent $PSScriptRoot)
Set-Location $RepoRoot

$pyExe = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $pyExe)) { $pyExe = "python" }

if ($Action -eq "VerifyInstall") {
    $checks = @(
        "analyzer\tirtcp.py",
        "config\tirnet_profiles.yaml",
        "config\tirnet_policy_gate.yaml",
        "config\tirnet_risk_model.yaml",
        "config\tirnet_tirad_compliance_map.yaml"
    )
    $missing = @($checks | Where-Object { -not (Test-Path $_) })
    if ($missing.Count -gt 0) {
        Write-Host "[FAIL] Missing deployment files: $($missing -join ', ')" -ForegroundColor Red
        exit 1
    }
    Write-Host "[PASS] TIRtcp Windows deployment verified ($($checks.Count) core files present)." -ForegroundColor Green
    exit 0
}

if ($Action -eq "SelfCheck") {
    & $pyExe -c "import json; from analyzer.core.product_security import run_self_security_assessment; r=run_self_security_assessment(); print(json.dumps(r, indent=2)); raise SystemExit(0 if r['passed'] else 1)"
    exit $LASTEXITCODE
}

if ($Action -eq "Backup") {
    $cmd = @("-m", "analyzer.tirtcp", "--backup-db", $DbPath, "--backup-dir", $BackupDir)
    if ($HmacKey) { $cmd += @("--seal-key", $HmacKey) }
    & $pyExe @cmd
    exit $LASTEXITCODE
}

if ($Action -eq "Recover") {
    if (-not $BackupFile) {
        Write-Host "[FAIL] -BackupFile is required for Recover action." -ForegroundColor Red
        exit 1
    }
    $cmd = @("-m", "analyzer.tirtcp", "--restore-db", $BackupFile, "--history-db", $DbPath)
    if ($HmacKey) { $cmd += @("--seal-key", $HmacKey) }
    & $pyExe @cmd
    exit $LASTEXITCODE
}
