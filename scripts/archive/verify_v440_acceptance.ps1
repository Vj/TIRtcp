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

Write-Host "`n=== TIRtcp v4.4.0 Full Platform Acceptance Gate (M1-M42) ===" -ForegroundColor Cyan

$required = @(
    "analyzer\tirtcp.py",
    "analyzer\core\tir_database.py",
    "analyzer\core\enterprise_manager.py",
    "analyzer\core\enterprise_workflow.py",
    "analyzer\core\distributed_coordinator.py",
    "analyzer\modules\online_intel\threat_intel_feed.py",
    "analyzer\integrations\siem_exporter.py",
    "analyzer\integrations\ticketing_connector.py",
    "analyzer\integrations\tir_web_ui.py",
    "config\threat_intel_sample.json",
    "docs\TIRNET_TIRAD_ACCEPTANCE_MATRIX.md",
    "CHANGELOG.md"
)
$missing = @($required | Where-Object { -not (Test-Path $_) })
Check-Gate "All v4.4.0 M1-M42 Artifacts" ($missing.Count -eq 0) $(if ($missing.Count -gt 0) { "Missing: $($missing -join ', ')" } else { "($($required.Count) files verified)" })

$pyExe = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $pyExe)) { $pyExe = "python" }

$tmpBase = Join-Path $env:TEMP ("tirtcp_v440_pytest_" + [guid]::NewGuid().ToString("N").Substring(0,8))
& $pyExe -m pytest -p no:cacheprovider --basetemp=$tmpBase -q tests/
Check-Gate "Full Pytest Regression Suite (M1-M42)" ($LASTEXITCODE -eq 0)
if (Test-Path $tmpBase) { Remove-Item -Recurse -Force $tmpBase -ErrorAction SilentlyContinue }

& $pyExe scripts\code_hygiene_check.py analyzer
Check-Gate "AST Code Hygiene (analyzer/)" ($LASTEXITCODE -eq 0)

if ($failures -eq 0) {
    Write-Host "`n[READY] TIRtcp v4.4.0 passed all platform acceptance gates (M1-M42)." -ForegroundColor Green
    exit 0
} else {
    Write-Host "`n[BLOCKED] $failures gate(s) failed." -ForegroundColor Red
    exit 1
}
