from __future__ import annotations

"""
TIRad Advanced ADCS Assessment (M27 - v4.3.0)
Extends adcs_audit.py (ESC1-ESC8) with strictly read-only metadata analysis for:
  - ESC9 / ESC10: Weak certificate mapping / CT_FLAG_NO_SECURITY_EXTENSION
  - ESC11: ICPR missing IF_ENFORCEENCRYPTICERTREQUEST RPC encryption
  - ESC13 / ESC14: Issuance Policy OID linked to privileged groups & weak explicit mapping
  - ESC15 / ESC16: Schema v1 SAN templates & CA-wide szOID_NTDS_CA_SECURITY_EXT disablement
  - PKI Cryptographic & Audit Hygiene: SHA-1 / <2048-bit CA keys & disabled CA audit filters
"""

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.modules.tirad.adcs_audit import CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, _is_low_priv

CT_FLAG_NO_SECURITY_EXTENSION = 0x00080000
IF_ENFORCEENCRYPTICERTREQUEST = 0x00000200
OID_NTDS_CA_SECURITY_EXT = "1.3.6.1.4.1.311.25.2"


def audit_advanced_adcs_posture(ad_data: Dict[str, Any]) -> List[Finding]:
    """Read-only advanced ADCS audit covering ESC9-ESC16 and PKI cryptographic/audit posture."""
    findings: List[Finding] = []
    adcs = (ad_data or {}).get("adcs") or {}
    templates = adcs.get("certificate_templates") or []
    cas = adcs.get("certificate_authorities") or []
    if not templates and not cas:
        return findings

    ts = datetime.now(timezone.utc).isoformat()
    domain = str(ad_data.get("domain") or "unknown.domain")
    strong_binding = adcs.get("strong_certificate_binding_enforcement")
    cert_map_methods = adcs.get("certificate_mapping_methods")

    esc9_10_hits: List[Dict[str, Any]] = []
    esc13_14_hits: List[Dict[str, Any]] = []
    esc15_hits: List[Dict[str, Any]] = []

    for tpl in templates:
        if not isinstance(tpl, dict) or tpl.get("enabled", True) is False:
            continue
        name = str(tpl.get("name") or tpl.get("cn") or "UnnamedTemplate")
        enroll_flag = int(tpl.get("enrollment_flag") or 0)
        name_flag = int(tpl.get("certificate_name_flag") or 0)
        schema_ver = int(tpl.get("schema_version") or 2)
        enrollees = [str(p) for p in (tpl.get("enrollment_principals") or [])]
        low_priv = [p for p in enrollees if _is_low_priv(p)]

        # ESC9 / ESC10: CT_FLAG_NO_SECURITY_EXTENSION or weak UPN/binding enforcement
        no_sec_ext = bool(tpl.get("no_security_extension")) or bool(enroll_flag & CT_FLAG_NO_SECURITY_EXTENSION)
        weak_binding = (strong_binding is not None and int(strong_binding) < 2) or bool(
            cert_map_methods is not None and int(cert_map_methods) & 0x04
        )
        if no_sec_ext or (low_priv and weak_binding):
            esc9_10_hits.append({
                "template": name,
                "no_security_extension": no_sec_ext,
                "strong_certificate_binding_enforcement": strong_binding,
                "certificate_mapping_methods": cert_map_methods,
            })

        # ESC13: Issuance policy OID linked to privileged AD group
        if low_priv and tpl.get("issuance_policy_linked_group"):
            esc13_14_hits.append({
                "classification": "ESC13",
                "template": name,
                "linked_group": tpl.get("issuance_policy_linked_group"),
                "low_priv_enrollees": low_priv,
            })

        # ESC14: Weak explicit altSecurityIdentities mapping
        if tpl.get("weak_explicit_mapping") is True:
            esc13_14_hits.append({
                "classification": "ESC14",
                "template": name,
                "detail": "Weak explicit certificate mapping enabled (X509IssuerSubject / X509RFC822)",
            })

        # ESC15 (EKUwu): Schema v1 template allowing SAN specification with application policies
        supplies_san = bool(tpl.get("enrollee_supplies_subject")) or bool(name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
        if schema_ver == 1 and low_priv and supplies_san:
            esc15_hits.append({"template": name, "schema_version": schema_ver, "low_priv_enrollees": low_priv})

    esc11_hits: List[Dict[str, Any]] = []
    esc16_hits: List[Dict[str, Any]] = []
    ca_hygiene_hits: List[Dict[str, Any]] = []

    for ca in cas:
        if not isinstance(ca, dict):
            continue
        ca_name = str(ca.get("name") or ca.get("hostname") or "EnterpriseCA")
        iface_flags = int(ca.get("interface_flags") or 0)
        # ESC11: ICPR RPC packet privacy not enforced
        if ca.get("enforce_encrypt_icert_request") is False or (
            "interface_flags" in ca and not (iface_flags & IF_ENFORCEENCRYPTICERTREQUEST)
        ):
            esc11_hits.append({"ca": ca_name, "interface_flags": iface_flags})

        # ESC16: Security extension globally disabled on CA
        disabled_exts = [str(e) for e in (ca.get("disabled_extensions") or [])]
        if ca.get("security_extension_disabled") is True or OID_NTDS_CA_SECURITY_EXT in disabled_exts:
            esc16_hits.append({"ca": ca_name, "disabled_extensions": disabled_exts})

        sig_alg = str(ca.get("signature_algorithm") or "").lower()
        key_bits = int(ca.get("key_size_bits") or 2048)
        audit_filter = ca.get("audit_filter_enabled")
        if ("sha1" in sig_alg) or (key_bits < 2048) or (audit_filter is False):
            ca_hygiene_hits.append({
                "ca": ca_name,
                "signature_algorithm": ca.get("signature_algorithm"),
                "key_size_bits": key_bits,
                "audit_filter_enabled": audit_filter,
            })

    if esc9_10_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-006",
                title="ADCS ESC9/ESC10 — Weak Certificate Mapping or Missing Security Extension",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(esc9_10_hits)} template/DC mapping configuration(s) lack strong SID certificate binding (ESC9/ESC10, CWE-290).",
                evidence={"domain": domain, "esc9_10_hits": esc9_10_hits[:20], "detection_methods": ["adcs_advanced_template_audit"], "cwe": "CWE-290", "cvss": 8.4, "timestamp_utc": ts},
                remediation="Remove CT_FLAG_NO_SECURITY_EXTENSION from templates and enforce StrongCertificateBindingEnforcement=2 on all Domain Controllers.",
            )
        )

    if esc11_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-007",
                title="ADCS ESC11 — CA RPC Enrollment (ICPR) Allows Unencrypted NTLM Relay",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(esc11_hits)} Enterprise CA(s) do not enforce IF_ENFORCEENCRYPTICERTREQUEST on ICPR RPC interfaces (ESC11, CWE-319).",
                evidence={"domain": domain, "esc11_cas": esc11_hits[:15], "detection_methods": ["adcs_ca_interface_audit"], "cwe": "CWE-319", "cvss": 8.1, "timestamp_utc": ts},
                remediation="Enable IF_ENFORCEENCRYPTICERTREQUEST via 'certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST' and restart CertSvc.",
            )
        )

    if esc13_14_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-008",
                title="ADCS ESC13/ESC14 — Issuance Policy Group Link or Weak Explicit Mapping",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Detected {len(esc13_14_hits)} ESC13/ESC14 privilege escalation vector(s) via issuance policy OID group links or weak explicit mappings.",
                evidence={"domain": domain, "hits": esc13_14_hits[:20], "detection_methods": ["adcs_advanced_template_audit"], "cwe": "CWE-269", "cvss": 9.0, "timestamp_utc": ts},
                remediation="Remove privileged group links from low-priv issuance policy OIDs and migrate altSecurityIdentities to strong X509IssuerSerialNumber/SHA1PublicKey mappings.",
            )
        )

    if esc15_hits or esc16_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-009",
                title="ADCS ESC15/ESC16 — Schema v1 SAN Abuse or Disabled CA Security Extension",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Detected {len(esc15_hits)} Schema v1 EKUwu template(s) (ESC15) and {len(esc16_hits)} CA(s) disabling szOID_NTDS_CA_SECURITY_EXT (ESC16).",
                evidence={"domain": domain, "esc15": esc15_hits[:15], "esc16": esc16_hits[:15], "detection_methods": ["adcs_ca_policy_audit"], "cwe": "CWE-295", "cvss": 9.1, "timestamp_utc": ts},
                remediation="Disable Schema v1 SAN templates (patch CVE-2024-49019) and remove szOID_NTDS_CA_SECURITY_EXT from CA DisableExtensionList.",
            )
        )

    if ca_hygiene_hits:
        findings.append(
            Finding(
                check_id="TIRAD-ADCS-010",
                title="ADCS Cryptographic Algorithm or CA Audit Logging Deficiency",
                category="TIRad Certificate Services (ADCS)",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(ca_hygiene_hits)} CA(s) use legacy SHA-1 / <2048-bit keys or lack CA audit logging (AuditFilter).",
                evidence={"domain": domain, "ca_hygiene": ca_hygiene_hits[:15], "detection_methods": ["adcs_pki_hygiene_audit"], "cwe": "CWE-327", "cvss": 5.8, "timestamp_utc": ts},
                remediation="Upgrade CA signing algorithms to SHA-256 with >= 2048-bit RSA/ECDSA keys and enable full CertSvc AuditFilter logging.",
            )
        )

    return findings
