from __future__ import annotations

"""
TIRnet Windows Endpoint Security Baseline Audit (M29 - v4.3.0)
Evaluates enterprise Windows endpoint/server hardening controls from collected baselines:
  - LSASS RunAsPPL, Credential Guard, WDigest caching & cached logon count
  - Windows Defender Tamper Protection, Attack Surface Reduction (ASR) & BitLocker
  - Local Admin Password Solution (LAPS) & AppLocker/WDAC allowlisting
  - PowerShell ScriptBlock logging, AMSI, command-line auditing & Print Spooler on DCs
"""

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity


def audit_windows_endpoint_baseline(baselines: List[Dict[str, Any]]) -> List[Finding]:
    """Audit Windows endpoint and server hardening baselines across host records."""
    findings: List[Finding] = []
    if not baselines:
        return findings

    ts = datetime.now(timezone.utc).isoformat()
    for host_rec in baselines:
        if not isinstance(host_rec, dict):
            continue
        # Skip plain patch inventory dicts that do not carry endpoint baseline properties
        baseline_keys = {
            "lsass_ppl", "credential_guard", "wdigest_enabled", "cached_logons_count",
            "defender_tamper_protection", "asr_enabled", "bitlocker_enabled",
            "laps_enabled", "applocker_enforced", "wdac_enforced",
            "ps_scriptblock_logging", "amsi_enabled", "command_line_auditing", "spooler_running",
        }
        if not (set(host_rec.keys()) & baseline_keys):
            continue

        host = str(host_rec.get("hostname") or host_rec.get("host") or host_rec.get("ip") or "unknown-host")
        is_dc = "dc" in str(host_rec.get("role") or "").lower() or bool(host_rec.get("is_dc"))
        host_issues = 0

        # 1. Credential Protection (LSASS PPL, Credential Guard, WDigest, Cached Logons)
        cred_gaps: List[str] = []
        if host_rec.get("lsass_ppl") is False:
            cred_gaps.append("LSASS RunAsPPL disabled")
        if host_rec.get("credential_guard") is False:
            cred_gaps.append("Credential Guard disabled")
        if host_rec.get("wdigest_enabled") is True:
            cred_gaps.append("WDigest UseLogonCredential enabled")
        if host_rec.get("cached_logons_count") is not None and int(host_rec["cached_logons_count"]) > 2:
            cred_gaps.append(f"CachedLogonsCount={host_rec['cached_logons_count']} (>2)")
        if cred_gaps:
            host_issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-WIN-001",
                    title="Weak Windows Credential Protection (LSASS PPL / Credential Guard / WDigest)",
                    category="TIRnet Windows Endpoint Baseline",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"Host '{host}' exposes memory credential extraction risks: {'; '.join(cred_gaps)} (CWE-522).",
                    evidence={"hostname": host, "gaps": cred_gaps, "detection_methods": ["win_endpoint_baseline_audit"], "cwe": "CWE-522", "cvss": 7.8, "timestamp_utc": ts},
                    remediation="Enable LSA Protection (RunAsPPL=1), Credential Guard, disable WDigest UseLogonCredential, and set CachedLogonsCount <= 2.",
                )
            )

        # 2. Defender Tamper Protection, ASR & BitLocker
        def_gaps: List[str] = []
        if host_rec.get("defender_tamper_protection") is False:
            def_gaps.append("Defender Tamper Protection disabled")
        if host_rec.get("asr_enabled") is False:
            def_gaps.append("Attack Surface Reduction (ASR) rules disabled")
        if host_rec.get("bitlocker_enabled") is False:
            def_gaps.append("BitLocker volume encryption disabled")
        if def_gaps:
            host_issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-WIN-002",
                    title="Windows Endpoint Exploit Prevention or Disk Encryption Gap",
                    category="TIRnet Windows Endpoint Baseline",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH if host_rec.get("defender_tamper_protection") is False else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"Host '{host}' lacks critical endpoint defenses: {'; '.join(def_gaps)} (CWE-693).",
                    evidence={"hostname": host, "gaps": def_gaps, "detection_methods": ["win_endpoint_baseline_audit"], "cwe": "CWE-693", "cvss": 7.1, "timestamp_utc": ts},
                    remediation="Enable Microsoft Defender Tamper Protection, deploy ASR rules in Block mode, and enforce BitLocker drive encryption.",
                )
            )

        # 3. LAPS & Application Control (AppLocker / WDAC)
        ctrl_gaps: List[str] = []
        if host_rec.get("laps_enabled") is False and not is_dc:
            ctrl_gaps.append("Windows LAPS not enabled")
        if host_rec.get("applocker_enforced") is False and host_rec.get("wdac_enforced") is False:
            ctrl_gaps.append("Neither AppLocker nor WDAC enforced")
        if ctrl_gaps:
            host_issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-WIN-003",
                    title="Missing LAPS or Application Allowlisting (AppLocker / WDAC)",
                    category="TIRnet Windows Endpoint Baseline",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH if host_rec.get("laps_enabled") is False else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"Host '{host}' has local lateral-movement / execution gaps: {'; '.join(ctrl_gaps)} (CWE-284).",
                    evidence={"hostname": host, "gaps": ctrl_gaps, "detection_methods": ["win_endpoint_baseline_audit"], "cwe": "CWE-284", "cvss": 7.4, "timestamp_utc": ts},
                    remediation="Deploy Windows LAPS to randomize local Administrator credentials and enforce WDAC or AppLocker allowlists.",
                )
            )

        # 4. Telemetry, AMSI, ScriptBlock Logging & DC Print Spooler
        tel_gaps: List[str] = []
        if host_rec.get("ps_scriptblock_logging") is False:
            tel_gaps.append("PowerShell ScriptBlock logging disabled")
        if host_rec.get("amsi_enabled") is False:
            tel_gaps.append("AMSI disabled")
        if host_rec.get("command_line_auditing") is False:
            tel_gaps.append("Process creation command-line auditing (4688) disabled")
        if is_dc and host_rec.get("spooler_running") is True:
            tel_gaps.append("Print Spooler running on Domain Controller (PrinterBug/SpoolSample risk)")
        if tel_gaps:
            host_issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-WIN-004",
                    title="Windows Telemetry, AMSI, or Domain Controller Spooler Hardening Gap",
                    category="TIRnet Windows Endpoint Baseline",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH if (is_dc and host_rec.get("spooler_running") is True) else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"Host '{host}' exhibits logging/hardening gaps: {'; '.join(tel_gaps)} (CWE-778).",
                    evidence={"hostname": host, "is_dc": is_dc, "gaps": tel_gaps, "detection_methods": ["win_endpoint_baseline_audit"], "cwe": "CWE-778", "cvss": 7.5 if is_dc else 5.3, "timestamp_utc": ts},
                    remediation="Enable PowerShell ScriptBlock logging, AMSI, Event 4688 command-line auditing, and disable Print Spooler on all Domain Controllers.",
                )
            )

        if host_issues == 0:
            findings.append(
                Finding(
                    check_id="TIRNET-WIN-001",
                    title="Windows Endpoint Security Baseline Compliant",
                    category="TIRnet Windows Endpoint Baseline",
                    status=FindingStatus.VERIFIED_PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"Host '{host}' passed LSASS/Credential Guard, Defender/ASR/BitLocker, LAPS/WDAC, and telemetry checks.",
                    evidence={"hostname": host, "detection_methods": ["win_endpoint_baseline_audit"], "timestamp_utc": ts},
                )
            )

    return findings
