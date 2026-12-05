from __future__ import annotations

"""
TIRnet Windows Remote Management Security Audit (M32 - v4.3.0)
Deep security posture evaluation for Windows administrative remote protocols:
  - WinRM CredSSP / Digest / Wildcard TrustedHosts / Channel Binding (CBT)
  - PowerShell Remoting (JEA enforcement) & WMI/DCOM KB5004442 authentication hardening
  - RDP Security Layer, Restricted Admin mode, session timeouts & shadowing controls
  - OpenSSH for Windows configuration (password auth, weak ciphers, ACLs)
"""

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity


def audit_remote_management_security(records: List[Dict[str, Any]]) -> List[Finding]:
    """Audit Windows remote management (WinRM, PSRemoting/JEA, WMI/DCOM, RDP, OpenSSH) posture."""
    findings: List[Finding] = []
    if not records:
        return findings

    ts = datetime.now(timezone.utc).isoformat()
    for rec in records:
        if not isinstance(rec, dict):
            continue
        host = str(rec.get("hostname") or rec.get("host") or rec.get("ip") or "unknown-host")
        issues = 0

        # 1. WinRM CredSSP / Digest / TrustedHosts wildcard / CBT
        winrm_gaps: List[str] = []
        if rec.get("winrm_credssp_enabled") is True:
            winrm_gaps.append("CredSSP credential delegation enabled")
        if rec.get("winrm_digest_enabled") is True:
            winrm_gaps.append("Digest auth enabled")
        trusted = str(rec.get("winrm_trusted_hosts") or "").strip()
        if trusted == "*" or "*" in trusted.split(","):
            winrm_gaps.append(f"Wildcard TrustedHosts ('{trusted}')")
        if rec.get("winrm_cbt_hardening") is False:
            winrm_gaps.append("Channel Binding (CBT) not hardened")
        if winrm_gaps:
            issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-RMGMT-001",
                    title="Insecure WinRM Delegation, TrustedHosts Wildcard, or Missing CBT",
                    category="TIRnet Remote Management Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"WinRM on '{host}' exposes credential theft / relay risks: {'; '.join(winrm_gaps)} (CWE-287).",
                    evidence={"hostname": host, "gaps": winrm_gaps, "detection_methods": ["winrm_policy_audit"], "cwe": "CWE-287", "cvss": 7.8, "timestamp_utc": ts},
                    remediation="Disable CredSSP/Digest on WinRM, clear wildcard TrustedHosts, enforce HTTPS with Kerberos, and require Strict CBT.",
                )
            )

        # 2. PowerShell Remoting / JEA & WMI/DCOM Hardening
        ps_gaps: List[str] = []
        if rec.get("ps_remoting_unrestricted") is True and rec.get("jea_configured") is False:
            ps_gaps.append("Unrestricted PowerShell Remoting without JEA constrained endpoints")
        if rec.get("dcom_auth_level_hardened") is False:
            ps_gaps.append("DCOM RPC_C_AUTHN_LEVEL_PKT_INTEGRITY (KB5004442) not enforced")
        if ps_gaps:
            issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-RMGMT-002",
                    title="Unconstrained PowerShell Remoting (No JEA) or Unhardened WMI/DCOM",
                    category="TIRnet Remote Management Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"Remote management on '{host}' lacks containment: {'; '.join(ps_gaps)} (CWE-269).",
                    evidence={"hostname": host, "gaps": ps_gaps, "detection_methods": ["psremoting_dcom_audit"], "cwe": "CWE-269", "cvss": 7.5, "timestamp_utc": ts},
                    remediation="Enforce Just Enough Administration (JEA) constrained PowerShell endpoints and RequireIntegrityActivationAuthenticationLevel=1 for DCOM.",
                )
            )

        # 3. RDP Advanced Hardening
        rdp_gaps: List[str] = []
        if str(rec.get("rdp_security_layer") or "").strip().lower() == "rdp":
            rdp_gaps.append("Legacy RDP SecurityLayer (non-TLS)")
        if rec.get("rdp_restricted_admin_enabled") is False and rec.get("rdp_remote_credential_guard") is False:
            rdp_gaps.append("Neither Restricted Admin nor Remote Credential Guard enabled")
        if rec.get("rdp_shadow_without_consent") is True:
            rdp_gaps.append("RDP session shadowing permitted without user consent")
        if rec.get("rdp_idle_timeout_minutes") == 0:
            rdp_gaps.append("RDP idle session timeout disabled (0)")
        if rdp_gaps:
            issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-RMGMT-003",
                    title="RDP Encryption, Credential Guard, Timeout, or Shadowing Weaknesses",
                    category="TIRnet Remote Management Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"RDP configuration on '{host}' has hardening gaps: {'; '.join(rdp_gaps)} (CWE-522).",
                    evidence={"hostname": host, "gaps": rdp_gaps, "detection_methods": ["rdp_hardening_audit"], "cwe": "CWE-522", "cvss": 6.5, "timestamp_utc": ts},
                    remediation="Enforce SSL/TLS SecurityLayer=2, enable Remote Credential Guard, require consent for RDP shadowing, and set <=15 min idle timeouts.",
                )
            )

        # 4. Windows OpenSSH Hardening
        ssh_gaps: List[str] = []
        if rec.get("openssh_password_auth_enabled") is True:
            ssh_gaps.append("OpenSSH PasswordAuthentication enabled")
        if rec.get("openssh_weak_ciphers"):
            ssh_gaps.append(f"Weak SSH ciphers/MACs: {rec.get('openssh_weak_ciphers')}")
        if rec.get("openssh_admin_keys_weak_acl") is True:
            ssh_gaps.append("Permissive ACL on administrators_authorized_keys")
        if ssh_gaps:
            issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-RMGMT-004",
                    title="Windows OpenSSH Weak Authentication, Cipher Suite, or Key ACL",
                    category="TIRnet Remote Management Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"OpenSSH service on '{host}' exhibits hardening gaps: {'; '.join(ssh_gaps)} (CWE-287).",
                    evidence={"hostname": host, "gaps": ssh_gaps, "detection_methods": ["openssh_config_audit"], "cwe": "CWE-287", "cvss": 6.4, "timestamp_utc": ts},
                    remediation="Disable OpenSSH PasswordAuthentication, enforce ChaCha20/AES-GCM ciphers, and restrict administrators_authorized_keys ACLs to SYSTEM/Administrators.",
                )
            )

        if issues == 0:
            findings.append(
                Finding(
                    check_id="TIRNET-RMGMT-001",
                    title="Windows Remote Management Security Baseline Compliant",
                    category="TIRnet Remote Management Security",
                    status=FindingStatus.VERIFIED_PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"Remote management controls (WinRM, JEA/DCOM, RDP, OpenSSH) on '{host}' meet baseline.",
                    evidence={"hostname": host, "detection_methods": ["winrm_policy_audit"], "timestamp_utc": ts},
                )
            )

    return findings
