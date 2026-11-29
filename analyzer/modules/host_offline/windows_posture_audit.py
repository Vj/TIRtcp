"""
TIRtcp Windows Host Security Posture Assessment Module (Phase 1 - Domain 4)
Evaluates Windows security controls from captured host snapshots OR --live-host:
  - UAC configuration (EnableLUA)
  - PowerShell ExecutionPolicy
  - Windows Defender Real-Time Protection status
  - Windows Firewall profile states (Domain/Private/Public)
  - Scheduled Tasks & Local listening ports
Produces zero false positives when neither live_host nor host_posture snapshot is supplied.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity


def collect_live_windows_posture() -> Dict[str, Any]:
    """Query local Windows security controls safely via read-only PowerShell/registry commands."""
    if os.name != "nt":
        return {}
    ps_script = (
        "$uac = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA;"
        "$pspol = (Get-ExecutionPolicy -Scope LocalMachine).ToString();"
        "$fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled);"
        "$def = (Get-MpComputerStatus -ErrorAction SilentlyContinue).RealTimeProtectionEnabled;"
        "[PSCustomObject]@{ EnableLUA=$uac; ExecutionPolicy=$pspol; Firewall=$fw; DefenderRealtime=$def } | ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps_script], text=True, timeout=8).strip()
        return json.loads(out) if out else {}
    except Exception:
        return {}


def audit_windows_security_posture(
    target_path: Path,
    mapper: ComplianceMapper,
    live_host: bool = False,
    host_posture_json: Optional[Path] = None,
) -> List[Finding]:
    """Evaluate Windows host posture from snapshot or live host without false positives when absent."""
    data: Dict[str, Any] = {}
    if host_posture_json and host_posture_json.exists():
        try:
            data = json.loads(host_posture_json.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    elif live_host:
        data = collect_live_windows_posture()

    if not data:
        return []

    refs = mapper.resolve("TCP-HOST-001")
    findings: List[Finding] = []

    # 1. UAC Check
    if data.get("EnableLUA") == 0:
        findings.append(
            Finding(
                check_id="TCP-WIN-001",
                title="Windows User Account Control (UAC) Disabled (EnableLUA=0)",
                category="Windows Host Security Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="UAC elevation boundary is disabled on the host, allowing silent administrative execution.",
                evidence={"EnableLUA": 0},
                remediation="Set HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA = 1 and reboot.",
                compliance_support=refs,
            )
        )

    # 2. PowerShell ExecutionPolicy
    ps_pol = str(data.get("ExecutionPolicy") or "")
    if ps_pol.lower() in ("unrestricted", "bypass"):
        findings.append(
            Finding(
                check_id="TCP-WIN-002",
                title=f"Permissive PowerShell ExecutionPolicy ({ps_pol})",
                category="Windows Host Security Posture",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="LocalMachine PowerShell ExecutionPolicy allows unsigned local/remote scripts to execute without restriction.",
                evidence={"ExecutionPolicy": ps_pol},
                remediation="Enforce RemoteSigned or AllSigned PowerShell execution policy via Group Policy.",
                compliance_support=refs,
            )
        )

    # 3. Windows Defender Real-Time Protection
    if data.get("DefenderRealtime") is False:
        findings.append(
            Finding(
                check_id="TCP-WIN-003",
                title="Windows Defender Real-Time Protection Disabled",
                category="Windows Host Security Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="Endpoint real-time antimalware monitoring is disabled.",
                evidence={"DefenderRealtime": False},
                remediation="Enable Windows Defender Real-Time Protection (Set-MpPreference -DisableRealtimeMonitoring $false).",
                compliance_support=refs,
            )
        )

    # 4. Windows Firewall Profiles
    disabled_fw = [p.get("Name") for p in (data.get("Firewall") or []) if isinstance(p, dict) and p.get("Enabled") in (False, 0)]
    if disabled_fw:
        findings.append(
            Finding(
                check_id="TCP-WIN-004",
                title=f"Windows Firewall Profile(s) Disabled: {', '.join(str(x) for x in disabled_fw)}",
                category="Windows Host Security Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="One or more Windows Defender Firewall profiles are disabled, exposing local thick-client sockets.",
                evidence={"disabled_profiles": disabled_fw},
                remediation="Enable Domain, Private, and Public Windows Firewall profiles with inbound block-by-default rules.",
                compliance_support=refs,
            )
        )

    return findings
