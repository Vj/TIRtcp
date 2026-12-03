from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

# msPKI-Certificate-Name-Flag & msPKI-Enrollment-Flag bitmasks
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
CT_FLAG_PEND_ALL_REQUESTS = 0x00000002
CA_EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000

AUTH_EKUS = {
    "1.3.6.1.5.5.7.3.2",       # Client Authentication
    "1.3.6.1.5.2.3.4",         # PKINIT Client Authentication
    "1.3.6.1.4.1.311.20.2.2",  # Smart Card Logon
    "2.5.29.37.0",             # Any Purpose
}
ANY_PURPOSE_EKU = "2.5.29.37.0"
ENROLLMENT_AGENT_EKU = "1.3.6.1.4.1.311.20.2.1"

LOW_PRIV_PRINCIPALS = {
    "domain users",
    "authenticated users",
    "everyone",
    "domain computers",
    "users",
}
DANGEROUS_TEMPLATE_RIGHTS = {"genericall", "writedacl", "writeowner", "genericwrite", "writeproperty"}
DANGEROUS_CA_RIGHTS = {"manageca", "managecertificates"}


def _is_low_priv(principal: str) -> bool:
    p = str(principal or "").strip().lower()
    if "\\" in p:
        p = p.split("\\", 1)[1]
    return p in LOW_PRIV_PRINCIPALS


def audit_adcs_posture(ad_data: Dict[str, Any]) -> List[Finding]:
    """
    Strictly read-only Active Directory Certificate Services (ADCS) configuration audit.
    Detects ESC1, ESC2/ESC3, ESC4, ESC6/ESC7, and ESC8 from template/CA metadata without
    requesting certificates or performing enrollment abuse.
    """
    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()
    domain = str(ad_data.get("domain") or "unknown.domain")
    adcs = ad_data.get("adcs") or {}
    templates = adcs.get("certificate_templates") or []
    cas = adcs.get("certificate_authorities") or []

    if not templates and not cas:
        return findings

    esc1_hits: List[Dict[str, Any]] = []
    esc23_hits: List[Dict[str, Any]] = []
    esc4_hits: List[Dict[str, Any]] = []

    for tpl in templates:
        if not isinstance(tpl, dict) or tpl.get("enabled", True) is False:
            continue
        name = str(tpl.get("name") or tpl.get("cn") or "UnnamedTemplate")
        name_flag = int(tpl.get("certificate_name_flag") or 0)
        enroll_flag = int(tpl.get("enrollment_flag") or 0)
        ra_sigs = int(tpl.get("authorized_signatures_required") or 0)
        ekus = [str(e).strip() for e in (tpl.get("ekus") or []) if str(e).strip()]
        enrollees = [str(p) for p in (tpl.get("enrollment_principals") or [])]

        low_priv_enrollees = [p for p in enrollees if _is_low_priv(p)]
        manager_approval = bool(tpl.get("manager_approval")) or bool(enroll_flag & CT_FLAG_PEND_ALL_REQUESTS)
        enrollee_supplies_san = bool(tpl.get("enrollee_supplies_subject")) or bool(name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
        allows_auth = (len(ekus) == 0) or bool(set(ekus) & AUTH_EKUS)

        # ESC1: Low-priv enrollment + Client Auth EKU + Enrollee Supplies SAN + No Manager Approval/RA sig
        if low_priv_enrollees and allows_auth and enrollee_supplies_san and not manager_approval and ra_sigs == 0:
            esc1_hits.append({
                "template": name,
                "low_priv_enrollees": low_priv_enrollees,
                "ekus": ekus or ["<SubCA / Empty EKU>"],
                "enrollee_supplies_subject": True,
                "manager_approval": False,
            })

        # ESC2 (Any Purpose / Empty EKU) or ESC3 (Certificate Request Agent EKU)
        is_esc2 = (len(ekus) == 0) or (ANY_PURPOSE_EKU in ekus)
        is_esc3 = ENROLLMENT_AGENT_EKU in ekus
        if low_priv_enrollees and (is_esc2 or is_esc3) and not manager_approval and ra_sigs == 0:
            esc23_hits.append({
                "template": name,
                "classification": "ESC2" if is_esc2 else "ESC3",
                "low_priv_enrollees": low_priv_enrollees,
                "ekus": ekus or ["<Empty EKU>"],
            })

        # ESC4: Low-privileged principal holds write/control ACLs on the template object
        for ace in tpl.get("acls") or []:
            if not isinstance(ace, dict):
                continue
            principal = str(ace.get("principal") or "")
            right = str(ace.get("right") or "").strip().lower().replace(" ", "")
            if _is_low_priv(principal) and right in DANGEROUS_TEMPLATE_RIGHTS:
                esc4_hits.append({"template": name, "principal": principal, "right": ace.get("right")})

    if esc1_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-001",
                title="ADCS ESC1 — Vulnerable Certificate Template Permits SAN Specification for Authentication",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=(
                    f"{len(esc1_hits)} published certificate template(s) in '{domain}' allow low-privileged enrollment "
                    "with Enrollee Supplies Subject (SAN) and authentication EKU without manager approval (CWE-295/ESC1)."
                ),
                evidence={"domain": domain, "esc1_templates": esc1_hits[:20], "cwe": "CWE-295", "cvss": 9.3, "timestamp_utc": ts},
                remediation="Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, require CA Manager Approval, or restrict enrollment ACLs to dedicated Tier-0 groups.",
            )
        )

    if esc23_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-002",
                title="ADCS ESC2/ESC3 — Overly Permissive Any-Purpose or Enrollment-Agent Template",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(esc23_hits)} published template(s) grant low-privileged users Any-Purpose or Certificate Request Agent EKUs without approval (ESC2/ESC3).",
                evidence={"domain": domain, "templates": esc23_hits[:20], "cwe": "CWE-269", "cvss": 8.4, "timestamp_utc": ts},
                remediation="Restrict enrollment on Any-Purpose and Enrollment-Agent templates to authorized administrators and require issuance signatures.",
            )
        )

    if esc4_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-003",
                title="ADCS ESC4 — Vulnerable Access Control Permissions on Certificate Template",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(esc4_hits)} certificate template ACL(s) allow low-privileged principals to modify template security settings (CWE-732/ESC4).",
                evidence={"domain": domain, "template_acls": esc4_hits[:20], "cwe": "CWE-732", "cvss": 9.1, "timestamp_utc": ts},
                remediation="Revoke GenericAll, WriteDACL, WriteOwner, and GenericWrite rights for non-Tier-0 principals on all Certificate Templates.",
            )
        )

    # CA-level checks: ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2), ESC7 (ManageCA/ManageCertificates), ESC8 (HTTP Web Enrollment)
    esc67_hits: List[Dict[str, Any]] = []
    esc8_hits: List[Dict[str, Any]] = []
    for ca in cas:
        if not isinstance(ca, dict):
            continue
        ca_name = str(ca.get("name") or ca.get("hostname") or "EnterpriseCA")
        edit_flags = int(ca.get("edit_flags") or 0)
        if bool(ca.get("editf_attributesubjectaltname2")) or bool(edit_flags & CA_EDITF_ATTRIBUTESUBJECTALTNAME2):
            esc67_hits.append({"ca": ca_name, "issue": "ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 enabled on CA"})
        for ace in ca.get("acls") or []:
            if not isinstance(ace, dict):
                continue
            principal = str(ace.get("principal") or "")
            right = str(ace.get("right") or "").strip().lower().replace(" ", "")
            if _is_low_priv(principal) and right in DANGEROUS_CA_RIGHTS:
                esc67_hits.append({"ca": ca_name, "issue": f"ESC7: Low-priv principal '{principal}' holds {ace.get('right')}"})
        if bool(ca.get("web_enrollment_http")) or (bool(ca.get("web_enrollment_enabled")) and ca.get("web_enrollment_epa") is False):
            esc8_hits.append({
                "ca": ca_name,
                "url": ca.get("web_enrollment_url") or f"http://{ca.get('hostname', ca_name)}/certsrv/",
                "http_enabled": bool(ca.get("web_enrollment_http")),
                "epa_enforced": ca.get("web_enrollment_epa"),
            })

    if esc67_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-004",
                title="ADCS ESC6/ESC7 — Dangerous Certificate Authority Configuration or Permissions",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Detected {len(esc67_hits)} high-risk CA policy/permission flaw(s) (ESC6 SAN flag or ESC7 ManageCA/ManageCertificates) in '{domain}'.",
                evidence={"domain": domain, "ca_issues": esc67_hits[:20], "cwe": "CWE-269", "cvss": 9.1, "timestamp_utc": ts},
                remediation="Remove EDITF_ATTRIBUTESUBJECTALTNAME2 (certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2) and restrict CA admin ACLs.",
            )
        )

    if esc8_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-005",
                title="ADCS ESC8 — HTTP Certificate Web Enrollment Exposed to NTLM Relay",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(esc8_hits)} ADCS Web Enrollment endpoint(s) accept HTTP or NTLM without Extended Protection for Authentication (EPA) (CWE-290/ESC8).",
                evidence={"domain": domain, "endpoints": esc8_hits[:15], "cwe": "CWE-290", "cvss": 8.8, "timestamp_utc": ts},
                remediation="Disable HTTP on /certsrv/, require HTTPS with Extended Protection for Authentication (EPA), or uninstall unused Web Enrollment roles.",
            )
        )

    if not (esc1_hits or esc23_hits or esc4_hits or esc67_hits or esc8_hits):
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-001",
                title="ADCS Certificate Templates and CA Configuration Meet Baseline",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Audited {len(templates)} certificate template(s) and {len(cas)} CA(s) in '{domain}'; no ESC1–ESC8 exposures detected.",
                evidence={"domain": domain, "templates_audited": len(templates), "cas_audited": len(cas), "timestamp_utc": ts},
            )
        )

    return findings
