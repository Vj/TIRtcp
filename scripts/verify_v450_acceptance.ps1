$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

$failures = 0
function Check-Gate {
    param([string]$Label, [bool]$Condition, [string]$Detail = "")
    if ($Condition) {
        Write-Host "[PASS] $Label $Detail" -ForegroundColor Green
    } else {
        Write-Host "[FAIL] $Label $Detail" -ForegroundColor Red
        $script:failures++
    }
}

Write-Host "`n=== TIRtcp v4.5.0 Full Platform Acceptance Gate (M1-M50) ===" -ForegroundColor Cyan

$required = @(
    "analyzer\tirtcp.py",
    "analyzer\core\tir_database.py",
    "analyzer\core\product_security.py",
    "analyzer\core\policy_gate.py",
    "analyzer\core\workspace_seal.py",
    "analyzer\modules\tirad\attack_path_engine.py",
    "analyzer\modules\tirnet\ollama_triage.py",
    "analyzer\integrations\tir_web_ui.py",
    "scripts\deploy_and_recover.ps1",
    "docs\TIRNET_TIRAD_ACCEPTANCE_MATRIX.md",
    "CHANGELOG.md"
)
$missing = @($required | Where-Object { -not (Test-Path $_) })
Check-Gate "All v4.5.0 M1-M50 Artifacts" ($missing.Count -eq 0) $(if ($missing.Count -gt 0) { "Missing: $($missing -join ', ')" } else { "($($required.Count) files verified)" })

$pyExe = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $pyExe)) { $pyExe = "python" }

$tmpBase = Join-Path $env:TEMP ("tirtcp_v450_pytest_" + [guid]::NewGuid().ToString("N").Substring(0,8))
& $pyExe -m pytest -p no:cacheprovider --basetemp=$tmpBase -q tests/
Check-Gate "Full Pytest Regression Suite (M1-M50)" ($LASTEXITCODE -eq 0)
if (Test-Path $tmpBase) { Remove-Item -Recurse -Force $tmpBase -ErrorAction SilentlyContinue }

& $pyExe scripts\code_hygiene_check.py analyzer
Check-Gate "AST Code Hygiene (analyzer/)" ($LASTEXITCODE -eq 0)

& $pyExe -m analyzer.tirtcp --self-security-check | Out-Null
Check-Gate "TIRtcp Self-Security Assessment" ($LASTEXITCODE -eq 0)

if ($failures -eq 0) {
    Write-Host "`n[READY] TIRtcp v4.5.0 passed all platform acceptance gates (M1-M50)." -ForegroundColor Green
    exit 0
} else {
    Write-Host "`n[BLOCKED] $failures gate(s) failed." -ForegroundColor Red
    exit 1
}
