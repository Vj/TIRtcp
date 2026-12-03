from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

# UAC flags & msDS-SupportedEncryptionTypes bitmasks
UAC_DONT_REQ_PREAUTH = 0x00400000
UAC_USE_DES_KEY_ONLY = 0x00200000
ETYPE_DES_CBC_CRC = 0x01
ETYPE_DES_CBC_MD5 = 0x02
ETYPE_RC4_HMAC = 0x04
ETYPE_AES128 = 0x08
ETYPE_AES256 = 0x10


def audit_kerberos_posture(ad_data: Dict[str, Any]) -> List[Finding]:
    """
    Strictly read-only directory configuration assessment for Kerberos exposure.
    Identifies Kerberoasting, AS-REP roasting, and weak encryption exposure from directory
    attributes ONLY — never requests TGS tickets for cracking or extracts password hashes.
    """
    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()
    domain = str(ad_data.get("domain") or "unknown.domain")
    users = ad_data.get("users") or []

    spn_accounts: List[Dict[str, Any]] = []
    asrep_accounts: List[Dict[str, Any]] = []
    weak_etype_accounts: List[Dict[str, Any]] = []

    for u in users:
        if not isinstance(u, dict) or u.get("enabled", True) is False:
            continue
        sam = str(u.get("sam_account_name") or u.get("name") or "")
        if sam.lower() == "krbtgt" or sam.endswith("$"):
            continue
        uac = int(u.get("user_account_control") or 0)
        spns = [s for s in (u.get("service_principal_names") or []) if str(s).strip()]
        etypes = int(u.get("supported_encryption_types") or 0)
        is_gmsa = bool(u.get("is_gmsa", False))
        is_priv = bool(u.get("admin_count") or u.get("is_privileged"))

        # 1. Kerberoasting Exposure (User accounts with SPNs, non-gMSA)
        if spns and not is_gmsa:
            rc4_allowed = (etypes == 0) or bool(etypes & ETYPE_RC4_HMAC)
            spn_accounts.append({
                "account": sam,
                "spns": spns[:5],
                "privileged": is_priv,
                "rc4_permitted": rc4_allowed,
                "password_age_days": u.get("password_age_days"),
            })

        # 2. AS-REP Roasting Exposure (DONT_REQ_PREAUTH)
        if bool(u.get("dont_req_preauth")) or bool(uac & UAC_DONT_REQ_PREAUTH):
            asrep_accounts.append({"account": sam, "privileged": is_priv})

        # 3. Weak Kerberos Encryption Types (DES or RC4-only without AES)
        has_des = bool(uac & UAC_USE_DES_KEY_ONLY) or bool(etypes & (ETYPE_DES_CBC_CRC | ETYPE_DES_CBC_MD5))
        rc4_only = bool(etypes & ETYPE_RC4_HMAC) and not bool(etypes & (ETYPE_AES128 | ETYPE_AES256))
        if has_des or rc4_only:
            weak_etype_accounts.append({"account": sam, "etypes_mask": etypes, "has_des": has_des, "rc4_only": rc4_only})

    if spn_accounts:
        has_priv_spn = any(a["privileged"] for a in spn_accounts)
        findings.append(
            Finding(
                check_id="TIRAD-KRB-001",
                title="Kerberoasting Exposure — User Accounts Configured with Service Principal Names (SPNs)",
                category="TIRad Kerberos Security",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH if has_priv_spn else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=(
                    f"{len(spn_accounts)} enabled non-gMSA user account(s) in '{domain}' have SPNs registered "
                    f"({sum(1 for a in spn_accounts if a['privileged'])} privileged), exposing service tickets to offline cracking (CWE-521)."
                ),
                evidence={
                    "domain": domain,
                    "exposed_spn_accounts": spn_accounts[:30],
                    "detection_method": "authorized_directory_attribute_query_only",
                    "cwe": "CWE-521",
                    "cvss": 8.1 if has_priv_spn else 6.5,
                    "timestamp_utc": ts,
                },
                remediation="Migrate service accounts to Group Managed Service Accounts (gMSA), enforce 25+ char random passwords, remove Admin privileges from SPN accounts, and restrict encryption to AES256.",
            )
        )

    if asrep_accounts:
        findings.append(
            Finding(
                check_id="TIRAD-KRB-002",
                title="AS-REP Roasting Exposure — Accounts Without Kerberos Pre-Authentication",
                category="TIRad Kerberos Security",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(asrep_accounts)} enabled account(s) in '{domain}' have DONT_REQ_PREAUTH set, allowing unauthenticated AS-REP retrieval (CWE-287).",
                evidence={"domain": domain, "asrep_accounts": asrep_accounts[:30], "cwe": "CWE-287", "cvss": 7.5, "timestamp_utc": ts},
                remediation="Uncheck 'Do not require Kerberos preauthentication' (clear UAC flag 0x400000) on all affected accounts and reset their passwords.",
            )
        )

    if weak_etype_accounts:
        findings.append(
            Finding(
                check_id="TIRAD-KRB-003",
                title="Weak Kerberos Encryption Types Configured (DES / RC4-Only)",
                category="TIRad Kerberos Security",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(weak_etype_accounts)} account(s) in '{domain}' permit legacy DES or RC4-only Kerberos encryption instead of AES128/AES256 (CWE-327).",
                evidence={"domain": domain, "weak_etype_accounts": weak_etype_accounts[:30], "cwe": "CWE-327", "cvss": 5.9, "timestamp_utc": ts},
                remediation="Disable DES and RC4 via GPO 'Network security: Configure encryption types allowed for Kerberos' and enforce AES128/AES256.",
            )
        )

    if not spn_accounts and not asrep_accounts and not weak_etype_accounts and users:
        findings.append(
            Finding(
                check_id="TIRAD-KRB-001",
                title="Kerberos Account Configuration Meets Baseline",
                category="TIRad Kerberos Security",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Audited {len(users)} user record(s) in '{domain}'; no SPN, AS-REP, or weak-etype exposures found.",
                evidence={"domain": domain, "users_audited": len(users), "timestamp_utc": ts},
            )
        )

    return findings
