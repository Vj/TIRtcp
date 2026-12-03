from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity


def audit_ntlm_and_relay_exposure(
    smb_records: List[Dict[str, Any]],
    ldap_records: Optional[List[Dict[str, Any]]] = None,
    ntlm_policies: Optional[List[Dict[str, Any]]] = None,
) -> List[Finding]:
    """
    Strictly passive / configuration-based NTLM policy and NTLM Relay Exposure assessment.
    Does NOT perform credential interception, authentication coercion, or relay execution.
    """
    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()

    # 1. NTLM authentication policy assessment (LmCompatibilityLevel < 5 allows LM/NTLMv1)
    for pol in ntlm_policies or []:
        host = str(pol.get("hostname") or pol.get("host") or "domain-policy")
        lm_level = pol.get("lm_compatibility_level")
        ntlmv1_observed = bool(pol.get("ntlmv1_observed", False))
        if (lm_level is not None and int(lm_level) < 5) or ntlmv1_observed:
            findings.append(
                Finding(
                    check_id="TIRNET-NTLM-001",
                    title="Weak NTLM Authentication Policy (NTLMv1 / LM Permitted)",
                    category="TIRnet NTLM & Relay Posture",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=(
                        f"Host/policy '{host}' permits legacy LM/NTLMv1 authentication "
                        f"(LmCompatibilityLevel={lm_level}, ntlmv1_observed={ntlmv1_observed}) (CWE-327)."
                    ),
                    evidence={
                        "hostname": host,
                        "lm_compatibility_level": lm_level,
                        "ntlmv1_observed": ntlmv1_observed,
                        "expected_config": "LmCompatibilityLevel=5 (Send NTLMv2 response only; refuse LM & NTLM)",
                        "cwe": "CWE-327",
                        "cvss": 7.8,
                        "detection_method": "passive_policy_review",
                        "timestamp_utc": ts,
                    },
                    remediation="Set 'Network security: LAN Manager authentication level' to level 5 (NTLMv2 only, refuse LM & NTLM) and audit NTLM usage via Operational logs.",
                )
            )

    # 2. NTLM Relay Exposure Correlation (SMB signing off + LDAP signing/CBT off + HTTP NTLM)
    unsigned_smb = [r.get("hostname") or r.get("host") for r in smb_records if r.get("signing_required") is False]
    unsigned_ldap = [
        r.get("hostname") or r.get("host")
        for r in (ldap_records or [])
        if r.get("ldap_signing_required") is False or r.get("channel_binding_enforced") is False
    ]
    http_ntlm_targets = [
        p.get("hostname") or p.get("host")
        for p in (ntlm_policies or [])
        if p.get("http_ntlm_without_epa") is True
    ]

    if unsigned_smb or unsigned_ldap or http_ntlm_targets:
        sev = Severity.CRITICAL if (unsigned_ldap or (unsigned_smb and http_ntlm_targets)) else Severity.HIGH
        findings.append(
            Finding(
                check_id="TIRNET-NTLM-002",
                title="NTLM Authentication Relay Exposure Conditions Identified",
                category="TIRnet NTLM & Relay Posture",
                status=FindingStatus.FAIL,
                severity=sev,
                confidence=Confidence.HIGH,
                affected_asset="Internal Infrastructure",
                summary=(
                    f"Configuration correlation identified NTLM relay exposure: {len(unsigned_smb)} host(s) without "
                    f"required SMB signing, {len(unsigned_ldap)} DC(s) without enforced LDAP signing/CBT, and "
                    f"{len(http_ntlm_targets)} HTTP service(s) accepting NTLM without EPA (CWE-290)."
                ),
                evidence={
                    "smb_signing_not_required_hosts": unsigned_smb[:25],
                    "ldap_signing_or_cbt_gaps": unsigned_ldap[:25],
                    "http_ntlm_no_epa_hosts": http_ntlm_targets[:25],
                    "expected_config": "SMB signing required + LDAP signing required + LDAP CBT enforced + HTTP EPA enabled",
                    "detection_method": "configuration_correlation_non_invasive",
                    "cwe": "CWE-290",
                    "cvss": 8.8 if sev == Severity.CRITICAL else 7.5,
                    "timestamp_utc": ts,
                },
                remediation="Enforce SMB signing across all hosts, require LDAP signing and Channel Binding on all Domain Controllers, enable EPA on IIS/ADCS, and restrict NTLM via GPO.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="TIRNET-NTLM-002",
                title="No NTLM Relay Exposure Conditions Detected",
                category="TIRnet NTLM & Relay Posture",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset="Internal Infrastructure",
                summary="Evaluated SMB, LDAP, and NTLM policy records enforce signing/channel binding protections against NTLM relay.",
                evidence={"timestamp_utc": ts},
            )
        )

    return findings
