from __future__ import annotations

"""
TIRad Identity Lifecycle Assessment (M28 - v4.3.0)
Read-only evaluation of identity joiner/mover/leaver hygiene and privilege governance:
  - Terminated/offboarded or ownerless accounts still active
  - Non-expiring or stale passwords on interactive/privileged accounts
  - Unmanaged service accounts & orphaned adminCount=1 accounts
  - Standing privileged access lacking PAM/access reviews
"""

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

UAC_PASSWD_NOTREQD = 0x00020
UAC_DONT_EXPIRE_PASSWORD = 0x10000


def audit_identity_lifecycle(ad_data: Dict[str, Any]) -> List[Finding]:
    """Audit identity joiner/mover/leaver lifecycle controls from AD snapshot metadata."""
    findings: List[Finding] = []
    users = list((ad_data or {}).get("users") or [])
    service_accounts = list((ad_data or {}).get("service_accounts") or [])
    lifecycle_meta = (ad_data or {}).get("identity_lifecycle") or {}
    if not users and not service_accounts and not lifecycle_meta:
        return findings

    ts = datetime.now(timezone.utc).isoformat()
    domain = str(ad_data.get("domain") or "unknown.domain")

    offboarded_active: List[str] = []
    non_expiring_pw: List[str] = []
    admin_count_orphans: List[str] = []
    unmanaged_svc: List[str] = []

    for u in users:
        if not isinstance(u, dict):
            continue
        sam = str(u.get("sam_account_name") or u.get("name") or "")
        enabled = u.get("enabled", True)
        uac = int(u.get("user_account_control") or 0)
        hr_status = str(u.get("hr_status") or "").strip().lower()

        if enabled and (u.get("offboarded") is True or hr_status in ("terminated", "offboarded", "leaver")):
            offboarded_active.append(sam)
        if enabled and (u.get("password_never_expires") is True or bool(uac & UAC_DONT_EXPIRE_PASSWORD) or int(u.get("password_age_days") or 0) > 365):
            if not u.get("is_gmsa"):
                non_expiring_pw.append(sam)
        if u.get("admin_count") == 1 and u.get("in_privileged_group") is False:
            admin_count_orphans.append(sam)
        if enabled and u.get("is_service_account") and not u.get("is_gmsa") and u.get("interactive_logon_allowed", True):
            unmanaged_svc.append(sam)

    for s in service_accounts:
        if not isinstance(s, dict):
            continue
        sname = str(s.get("sam_account_name") or s.get("name") or "")
        if s.get("enabled", True) and not s.get("is_gmsa") and (s.get("owner_missing") or s.get("shared_credentials") or int(s.get("password_age_days") or 0) > 180):
            unmanaged_svc.append(sname)

    issues = 0
    if offboarded_active:
        issues += 1
        findings.append(
            Finding(
                check_id="TIRAD-LIFE-001",
                title="Active Accounts Belonging to Terminated or Offboarded Identities",
                category="TIRad Identity Lifecycle",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(offboarded_active)} enabled account(s) in '{domain}' remain active despite terminated/offboarded HR status (CWE-284).",
                evidence={"domain": domain, "accounts": offboarded_active[:25], "detection_methods": ["ad_hr_lifecycle_correlation"], "cwe": "CWE-284", "cvss": 8.0, "timestamp_utc": ts},
                remediation="Automate immediate account disablement and token revocation upon HR termination/offboarding events.",
            )
        )

    if non_expiring_pw:
        issues += 1
        findings.append(
            Finding(
                check_id="TIRAD-LIFE-002",
                title="Enabled Accounts with Non-Expiring or Stale Passwords (>365 Days)",
                category="TIRad Identity Lifecycle",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(non_expiring_pw)} enabled user/non-gMSA account(s) in '{domain}' use PasswordNeverExpires or stale passwords > 365 days (CWE-262).",
                evidence={"domain": domain, "accounts": non_expiring_pw[:25], "detection_methods": ["ad_uac_password_age_audit"], "cwe": "CWE-262", "cvss": 5.9, "timestamp_utc": ts},
                remediation="Clear DONT_EXPIRE_PASSWORD on standard accounts, migrate services to gMSA, and enforce MFA + compromised-password protection.",
            )
        )

    if admin_count_orphans or unmanaged_svc:
        issues += 1
        findings.append(
            Finding(
                check_id="TIRAD-LIFE-003",
                title="Orphaned AdminCount=1 Accounts or Unmanaged Non-gMSA Service Accounts",
                category="TIRad Identity Lifecycle",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=(
                    f"Detected {len(admin_count_orphans)} orphaned adminCount=1 account(s) retaining AdminSDHolder ACLs "
                    f"and {len(unmanaged_svc)} unmanaged/stale non-gMSA service account(s) in '{domain}' (CWE-269)."
                ),
                evidence={
                    "domain": domain,
                    "admin_count_orphans": admin_count_orphans[:20],
                    "unmanaged_service_accounts": unmanaged_svc[:20],
                    "detection_methods": ["ad_lifecycle_privilege_audit"],
                    "cwe": "CWE-269",
                    "cvss": 7.5,
                    "timestamp_utc": ts,
                },
                remediation="Reset ACL inheritance and clear adminCount on former privileged accounts; migrate service accounts to gMSAs with assigned owners.",
            )
        )

    review_days = int(lifecycle_meta.get("last_access_review_days") or 0)
    if lifecycle_meta.get("standing_priv_without_pam") is True or review_days > 180:
        issues += 1
        findings.append(
            Finding(
                check_id="TIRAD-LIFE-004",
                title="Standing Privileged Access Without PAM or Overdue Access Recertification",
                category="TIRad Identity Lifecycle",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Identity lifecycle governance in '{domain}' lacks JIT/PAM enforcement or access recertification ({review_days} days since last review).",
                evidence={"domain": domain, "lifecycle_governance": lifecycle_meta, "detection_methods": ["identity_governance_audit"], "cwe": "CWE-269", "cvss": 6.4, "timestamp_utc": ts},
                remediation="Implement Just-In-Time (JIT) PAM elevation and enforce >= semi-annual privileged entitlement recertification.",
            )
        )

    if issues == 0:
        findings.append(
            Finding(
                check_id="TIRAD-LIFE-001",
                title="Identity Lifecycle & Account Hygiene Controls Meet Baseline",
                category="TIRad Identity Lifecycle",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Audited {len(users)} user(s) and {len(service_accounts)} service account(s) in '{domain}'; no offboarded active, orphaned adminCount, or stale password gaps detected.",
                evidence={"domain": domain, "users_audited": len(users), "service_accounts_audited": len(service_accounts), "detection_methods": ["ad_lifecycle_privilege_audit"], "timestamp_utc": ts},
            )
        )

    return findings
