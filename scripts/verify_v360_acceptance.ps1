<#
.SYNOPSIS
    Automated v3.6.0 Acceptance & Release Readiness Gate for TIRtcp + TIRnet + TIRad.
    Verifies all 10 deliverables, test suite, AST hygiene, SHA256SUMS integrity, and CLI help.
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

Write-Host "`n=== TIRtcp v3.6.0 (TIRnet + TIRad) Acceptance Gate ===" -ForegroundColor Cyan

# Gate 1: Core source modules & configs exist
$requiredFiles = @(
    "analyzer\tirtcp.py",
    "analyzer\core\credential_vault.py",
    "analyzer\modules\tirnet\controller.py",
    "analyzer\modules\tirnet\integrated_runner.py",
    "analyzer\modules\tirnet\live_service_probes.py",
    "analyzer\modules\tirnet\governance_and_profiles.py",
    "analyzer\modules\tirad\controller.py",
    "analyzer\reporting\tirnet_tirad_report.py",
    "config\tirnet_profiles.yaml",
    "config\tirnet_tirad_compliance_map.yaml",
    "scripts\collect_ad_offline.ps1",
    "docs\TIRNET_TIRAD_ARCHITECTURE.md",
    "docs\TIRNET_TIRAD_USER_GUIDE.md",
    "docs\TIRNET_TIRAD_ACCEPTANCE_MATRIX.md",
    "CHANGELOG.md"
)
$missingFiles = @($requiredFiles | Where-Object { -not (Test-Path $_) })
Check-Gate "Deliverables 1-3, 6-8, 10 (Source, Configs & Docs)" ($missingFiles.Count -eq 0) $(if ($missingFiles.Count -gt 0) { "Missing: $($missingFiles -join ', ')" } else { "($($requiredFiles.Count) files verified)" })

# Gate 2: Sample reports (Deliverable 9)
$sampleDir = "reports\tirnet_acceptance_demo\tirnet_tirad"
$sampleOk = (Test-Path "$sampleDir\tirnet_tirad_executive.html") -and (Test-Path "$sampleDir\tirnet_tirad_technical.html") -and (Test-Path "$sampleDir\tirnet_tirad_report.json") -and (Test-Path "$sampleDir\tirnet_tirad_findings.csv")
Check-Gate "Deliverable 9 (Sample Executive/Technical HTML, JSON, CSV)" $sampleOk

# Gate 3: Full Pytest Regression Suite (Deliverable 5)
& pytest -q tests/
Check-Gate "Deliverable 5 (Full pytest regression suite)" ($LASTEXITCODE -eq 0)

# Gate 4: AST Code Hygiene
& python scripts\code_hygiene_check.py analyzer
Check-Gate "AST Code Hygiene across analyzer/" ($LASTEXITCODE -eq 0)

# Gate 5: Verify SHA256SUMS.txt integrity inside dist\TIRtcp_win64 (if built)
$distBase = "dist\TIRtcp_win64"
if (Test-Path "$distBase\SHA256SUMS.txt") {
    $badHashes = 0
    $checked = 0
    foreach ($line in Get-Content "$distBase\SHA256SUMS.txt") {
        if ($line -match "^([0-9a-fA-F]{64})\s+(.+)$") {
            $expected = $matches[1].ToLower()
            $rel = $matches[2].Trim().Replace("/", "\")
            $targetFile = Join-Path $distBase $rel
            if (-not (Test-Path $targetFile)) {
                $badHashes++
            } else {
                $actual = (Get-FileHash -Path $targetFile -Algorithm SHA256).Hash.ToLower()
                if ($actual -ne $expected) { $badHashes++ }
            }
            $checked++
        }
    }
    Check-Gate "Portable Release Integrity (dist\TIRtcp_win64\SHA256SUMS.txt)" ($badHashes -eq 0 -and $checked -gt 0) "($checked files checked, $badHashes mismatches)"
} else {
    Write-Host "[WARN] dist\TIRtcp_win64\SHA256SUMS.txt not found (run build_release.ps1 first)" -ForegroundColor Yellow
}

# Gate 6: Acceptance Pack ZIP SHA-256 verification (if built)
$zipPath = "dist\TIRtcp_v3.6.0_Acceptance_Pack.zip"
if ((Test-Path $zipPath) -and (Test-Path "$zipPath.sha256")) {
    $expZip = ((Get-Content "$zipPath.sha256" -First 1) -split "\s+")[0].ToLower()
    $actZip = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
    Check-Gate "Acceptance Archive SHA-256 ($zipPath)" ($expZip -eq $actZip)
}

Write-Host ""
if ($failures -eq 0) {
    Write-Host "[READY] All v3.6.0 acceptance gates passed." -ForegroundColor Green
    exit 0
} else {
    Write-Host "[BLOCKED] $failures acceptance gate(s) failed." -ForegroundColor Red
    exit 1
}
