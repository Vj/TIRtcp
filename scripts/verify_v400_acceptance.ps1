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

Write-Host "`n=== TIRtcp v4.0.0 Full Platform Acceptance Gate (M1-M17) ===" -ForegroundColor Cyan

$required = @(
    "analyzer\tirtcp.py",
    "analyzer\core\credential_vault.py",
    "analyzer\core\tir_database.py",
    "analyzer\modules\tirnet\controller.py",
    "analyzer\modules\tirnet\integrated_runner.py",
    "analyzer\modules\tirnet\live_service_probes.py",
    "analyzer\modules\tirnet\governance_and_profiles.py",
    "analyzer\modules\tirnet\ollama_triage.py",
    "analyzer\modules\tirad\controller.py",
    "analyzer\modules\tirad\adcs_audit.py",
    "analyzer\modules\tirad\gpo_sysvol_audit.py",
    "analyzer\modules\tirad\live_ad_collector.py",
    "analyzer\reporting\tirnet_tirad_report.py",
    "analyzer\integrations\siem_exporter.py",
    "analyzer\integrations\tir_web_ui.py",
    "config\tirnet_profiles.yaml",
    "config\tirnet_tirad_compliance_map.yaml",
    "scripts\collect_ad_offline.ps1",
    "scripts\package_offline_update.py",
    "scripts\export_audit_evidence.py",
    "scripts\schedule_tirnet_assessment.ps1",
    "docs\TIRNET_TIRAD_ARCHITECTURE.md",
    "docs\TIRNET_TIRAD_USER_GUIDE.md",
    "docs\TIRNET_TIRAD_ACCEPTANCE_MATRIX.md",
    "CHANGELOG.md"
)
$missing = @($required | Where-Object { -not (Test-Path $_) })
Check-Gate "All v4.0.0 Modules, Configs, Ops Scripts & Docs" ($missing.Count -eq 0) $(if ($missing.Count -gt 0) { "Missing: $($missing -join ', ')" } else { "($($required.Count) files verified)" })

& pytest -q tests/
Check-Gate "Full Pytest Regression Suite" ($LASTEXITCODE -eq 0)

& python scripts\code_hygiene_check.py analyzer
Check-Gate "AST Code Hygiene (analyzer/)" ($LASTEXITCODE -eq 0)

if ($failures -eq 0) {
    Write-Host "`n[READY] TIRtcp v4.0.0 passed all platform acceptance gates." -ForegroundColor Green
    exit 0
} else {
    Write-Host "`n[BLOCKED] $failures gate(s) failed." -ForegroundColor Red
    exit 1
}
