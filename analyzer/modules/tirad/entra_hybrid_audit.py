from __future__ import annotations

"""
TIRad Entra ID & Hybrid Identity Security Audit (M26 - v4.3.0)
Strictly read-only offline/metadata analysis of hybrid identity posture:
  - Seamless SSO (AZUREADSSOACC) Kerberos key rotation & PHS exposure
  - Entra Connect / AD Connect sync account & server Tier-0 hardening
  - Conditional Access, legacy authentication & privileged MFA enforcement
  - Enterprise App / Service Principal permissions & stale secret/cert hygiene
"""

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

HIGH_RISK_GRAPH_PERMS = {
    "application.readwrite.all",
    "appRoleAssignment.readwrite.all".lower(),
    "directory.readwrite.all",
    "rolemanagement.readwrite.directory",
    "privilegedaccess.readwrite.azuread",
    "mail.readwrite",
}


def audit_entra_hybrid_posture(ad_data: Dict[str, Any]) -> List[Finding]:
    """Audit Entra ID & Hybrid Identity security posture from ad_data['entra_hybrid']."""
    findings: List[Finding] = []
    entra = (ad_data or {}).get("entra_hybrid") or {}
    if not isinstance(entra, dict) or not entra:
        return findings

    ts = datetime.now(timezone.utc).isoformat()
    tenant = str(entra.get("tenant_domain") or ad_data.get("domain") or "unknown.onmicrosoft.com")
    issues_found = 0

    # 1. Seamless SSO (AZUREADSSOACC) key rotation & PHS
    sso = entra.get("seamless_sso") or {}
    if sso.get("enabled"):
        key_age = int(sso.get("kerberos_key_age_days") or 0)
        if key_age > 30 or sso.get("password_hash_sync_without_mfa") is True:
            issues_found += 1
            findings.append(
                Finding(
                    check_id="TIRAD-ENTRA-001",
                    title="Hybrid Seamless SSO (AZUREADSSOACC) Stale Key or Weak MFA Posture",
                    category="TIRad Entra & Hybrid Identity",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=tenant,
                    summary=(
                        f"Seamless SSO on '{tenant}' has AZUREADSSOACC Kerberos key age of {key_age} day(s) "
                        f"or Password Hash Sync without mandatory MFA, raising Silver Ticket / credential replay risk (CWE-324)."
                    ),
                    evidence={
                        "tenant": tenant,
                        "seamless_sso": sso,
                        "expected_config": "AZUREADSSOACC key rotated <= 30 days and MFA enforced",
                        "actual_config": f"key_age_days={key_age}",
                        "detection_methods": ["entra_hybrid_config_audit"],
                        "cwe": "CWE-324",
                        "cvss": 8.0,
                        "timestamp_utc": ts,
                    },
                    remediation="Rotate the AZUREADSSOACC computer account Kerberos decryption key every 30 days and enforce MFA via Conditional Access.",
                )
            )

    # 2. Entra Connect / AD Connect Sync Account & Server Hardening
    sync = entra.get("ad_connect") or {}
    if sync:
        sync_acct = str(sync.get("sync_account") or "MSOL_sync")
        over_priv = bool(sync.get("has_domain_admin")) or bool(sync.get("has_excessive_acls"))
        unhardened_srv = sync.get("server_tier0_hardened") is False or bool(sync.get("non_admin_rdp_allowed"))
        if over_priv or unhardened_srv:
            issues_found += 1
            findings.append(
                Finding(
                    check_id="TIRAD-ENTRA-002",
                    title="Entra Connect (AD Connect) Sync Account or Host Tier-0 Isolation Gap",
                    category="TIRad Entra & Hybrid Identity",
                    status=FindingStatus.FAIL,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    affected_asset=f"{tenant} ({sync_acct})",
                    summary=(
                        f"Entra Connect configuration for '{sync_acct}' exhibits excessive AD privileges "
                        f"(domain_admin={sync.get('has_domain_admin')}) or non-Tier-0 server isolation (CWE-269)."
                    ),
                    evidence={
                        "tenant": tenant,
                        "ad_connect": sync,
                        "detection_methods": ["entra_connect_posture_audit"],
                        "cwe": "CWE-269",
                        "cvss": 9.1,
                        "timestamp_utc": ts,
                    },
                    remediation="Isolate the Entra Connect server as a Tier-0 asset, restrict sync account rights strictly to required replication permissions, and block non-Tier-0 logons.",
                )
            )

    # 3. Conditional Access, Legacy Auth & Privileged MFA
    ca = entra.get("conditional_access") or {}
    if ca:
        legacy_allowed = ca.get("legacy_auth_allowed") is True
        admin_mfa_missing = ca.get("privileged_mfa_enforced") is False
        no_sec_defaults = ca.get("security_defaults_enabled") is False and int(ca.get("enabled_policy_count") or 0) == 0
        if legacy_allowed or admin_mfa_missing or no_sec_defaults:
            issues_found += 1
            findings.append(
                Finding(
                    check_id="TIRAD-ENTRA-003",
                    title="Entra ID Conditional Access Allows Legacy Auth or Lacks Privileged MFA",
                    category="TIRad Entra & Hybrid Identity",
                    status=FindingStatus.FAIL,
                    severity=Severity.CRITICAL if admin_mfa_missing else Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=tenant,
                    summary=(
                        f"Tenant '{tenant}' permits legacy authentication ({legacy_allowed}) or lacks enforced "
                        f"phishing-resistant MFA for privileged roles ({admin_mfa_missing}) (CWE-306/CWE-287)."
                    ),
                    evidence={
                        "tenant": tenant,
                        "conditional_access": ca,
                        "detection_methods": ["entra_ca_policy_audit"],
                        "cwe": "CWE-306",
                        "cvss": 9.0 if admin_mfa_missing else 7.8,
                        "timestamp_utc": ts,
                    },
                    remediation="Block legacy authentication protocols via Conditional Access and enforce phishing-resistant MFA for all Entra ID and hybrid administrative roles.",
                )
            )

    # 4. Over-privileged Enterprise Apps / Service Principals & Stale Credentials
    apps = entra.get("service_principals") or []
    risky_apps: List[Dict[str, Any]] = []
    for app in apps:
        if not isinstance(app, dict):
            continue
        perms = [str(p).strip() for p in (app.get("app_roles") or app.get("permissions") or [])]
        matched_perms = [p for p in perms if p.lower() in HIGH_RISK_GRAPH_PERMS]
        stale_secret = int(app.get("max_secret_age_days") or 0) > 365
        if matched_perms or stale_secret:
            risky_apps.append({
                "app_name": app.get("display_name") or app.get("app_id") or "UnknownApp",
                "high_risk_permissions": matched_perms,
                "max_secret_age_days": app.get("max_secret_age_days"),
            })
    if risky_apps:
        issues_found += 1
        findings.append(
            Finding(
                check_id="TIRAD-ENTRA-004",
                title="Over-Privileged Entra Service Principals or Long-Lived Application Secrets",
                category="TIRad Entra & Hybrid Identity",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=tenant,
                summary=f"{len(risky_apps)} Entra application(s)/service principal(s) in '{tenant}' hold high-risk directory permissions or secrets older than 365 days (CWE-269).",
                evidence={
                    "tenant": tenant,
                    "risky_applications": risky_apps[:20],
                    "detection_methods": ["entra_app_permission_audit"],
                    "cwe": "CWE-269",
                    "cvss": 8.2,
                    "timestamp_utc": ts,
                },
                remediation="Apply least-privilege Graph API permissions, migrate client secrets to short-lived certificates or managed identities, and enforce annual credential rotation.",
            )
        )

    if issues_found == 0:
        findings.append(
            Finding(
                check_id="TIRAD-ENTRA-001",
                title="Entra ID & Hybrid Identity Posture Meets Security Baseline",
                category="TIRad Entra & Hybrid Identity",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=tenant,
                summary=f"Audited Entra ID and hybrid identity configuration for '{tenant}'; Seamless SSO, AD Connect, Conditional Access, and App permissions meet baseline.",
                evidence={"tenant": tenant, "detection_methods": ["entra_hybrid_config_audit"], "timestamp_utc": ts},
            )
        )

    return findings
