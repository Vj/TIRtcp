<#
.SYNOPSIS
    Consolidated Production Acceptance Gate for TIRtcp v1.0.0 (M1-M50 + Thick-Client Phases 0-4)
#>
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

Write-Host "`n=== TIRtcp v1.0.0 Production Release Acceptance Gate ===" -ForegroundColor Cyan

$required = @(
    "analyzer\__init__.py",
    "analyzer\tirtcp.py",
    "analyzer\core\schema.py",
    "analyzer\core\tir_database.py",
    "analyzer\core\product_security.py",
    "analyzer\core\finding_validator.py",
    "analyzer\core\evidence_intelligence.py",
    "analyzer\core\false_positive_manager.py",
    "analyzer\core\risk_scoring.py",
    "analyzer\core\remediation_verifier.py",
    "analyzer\core\enterprise_manager.py",
    "analyzer\core\enterprise_workflow.py",
    "analyzer\core\distributed_coordinator.py",
    "analyzer\core\policy_gate.py",
    "analyzer\core\workspace_seal.py",
    "analyzer\integrations\tir_web_ui.py",
    "analyzer\integrations\siem_exporter.py",
    "analyzer\integrations\ticketing_connector.py",
    "collector\collect_host.py",
    "config\compliance_map.yaml",
    "config\tirnet_tirad_compliance_map.yaml",
    "config\tirnet_policy_gate.yaml",
    "config\tirnet_risk_model.yaml",
    "scripts\deploy_and_recover.ps1",
    "scripts\build_release.ps1",
    "requirements.txt",
    "pyproject.toml",
    "tirtcp.spec",
    "tirtcp-collector.spec"
)
$missing = @($required | Where-Object { -not (Test-Path $_) })
Check-Gate "Consolidated Core & Release Artifacts" ($missing.Count -eq 0) $(if ($missing.Count -gt 0) { "Missing: $($missing -join ', ')" } else { "($($required.Count) files verified)" })

$pyExe = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $pyExe)) { $pyExe = "python" }

$tmpBase = Join-Path $env:TEMP ("tirtcp_v1_pytest_" + [guid]::NewGuid().ToString("N").Substring(0,8))
& $pyExe -m pytest -p no:cacheprovider --basetemp=$tmpBase -q tests/
Check-Gate "Full Pytest Suite (All Phases & M1-M50)" ($LASTEXITCODE -eq 0)
if (Test-Path $tmpBase) { Remove-Item -Recurse -Force $tmpBase -ErrorAction SilentlyContinue }

& $pyExe scripts\code_hygiene_check.py analyzer
Check-Gate "Strict AST Code Hygiene (0 blind except-pass)" ($LASTEXITCODE -eq 0)

& $pyExe -m analyzer.tirtcp --self-security-check | Out-Null
Check-Gate "TIRtcp Self-Security Assessment" ($LASTEXITCODE -eq 0)

if ($failures -eq 0) {
    Write-Host "`n[READY] TIRtcp v1.0.0 passed all consolidated production acceptance gates." -ForegroundColor Green
    exit 0
} else {
    Write-Host "`n[BLOCKED] $failures gate(s) failed." -ForegroundColor Red
    exit 1
}
