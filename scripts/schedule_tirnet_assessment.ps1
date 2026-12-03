<#
.SYNOPSIS
    Manage recurring unattended read-only TIRnet/TIRad assessments via Windows Task Scheduler.
.EXAMPLE
    .\scripts\schedule_tirnet_assessment.ps1 -Action Register -Subnet 192.168.10.0/24 -Profile unauth_quick -DryRun
#>
param(
    [ValidateSet("Register", "List", "Remove")]
    [string]$Action = "List",
    [string]$TaskName = "TIRtcp_TIRnet_Recurring_Sweep",
    [string]$Subnet = "10.10.0.0/24",
    [string]$Profile = "unauth_quick",
    [string]$DcHost = "",
    [ValidateSet("DAILY", "WEEKLY")]
    [string]$Frequency = "WEEKLY",
    [string]$StartTime = "02:00",
    [string]$OutputRoot = "reports\scheduled",
    [switch]$DryRun
)

$RepoRoot = (Split-Path -Parent $PSScriptRoot)
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$ScopeFile = Join-Path $RepoRoot "evidence\scope.txt"

if ($Action -eq "List") {
    schtasks /Query /TN $TaskName /FO LIST /V 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[*] Scheduled task '$TaskName' is not currently registered." -ForegroundColor Yellow
    }
    exit 0
}

if ($Action -eq "Remove") {
    if ($DryRun) {
        Write-Host "[DRY-RUN] schtasks /Delete /TN `"$TaskName`" /F" -ForegroundColor Cyan
        exit 0
    }
    schtasks /Delete /TN $TaskName /F
    exit $LASTEXITCODE
}

$dcArg = if ($DcHost) { " --tirad-dc $DcHost" } else { "" }
$outDir = Join-Path $RepoRoot $OutputRoot
$taskCmd = "`"$PythonExe`" -m analyzer.tirtcp --target `"$ScopeFile`" --tirnet-profile $Profile --tirnet-subnet $Subnet --tirnet-allowlist $Subnet$dcArg --tirnet-resume --engagement-id ENG-SCHED --output `"$outDir`""

$schedArgs = @("/Create", "/SC", $Frequency, "/TN", $TaskName, "/TR", $taskCmd, "/ST", $StartTime, "/F")
if ($Frequency -eq "WEEKLY") {
    $schedArgs += @("/D", "SUN")
}

if ($DryRun) {
    Write-Host "[DRY-RUN] Command preview:" -ForegroundColor Cyan
    Write-Host ("schtasks " + ($schedArgs -join " "))
    exit 0
}

& schtasks @schedArgs
if ($LASTEXITCODE -eq 0) {
    Write-Host "[+] Registered recurring TIRnet task '$TaskName' ($Frequency @ $StartTime)" -ForegroundColor Green
} else {
    Write-Host "[!] Task registration failed (exit $LASTEXITCODE). Re-run in an elevated PowerShell if required." -ForegroundColor Red
}
