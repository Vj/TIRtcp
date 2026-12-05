from __future__ import annotations

"""
TIRnet Advanced DNS Security Audit (M31 - v4.3.0)
Extends basic DNS open-recursion/AXFR checks with enterprise DNS & ADIDNS posture:
  - DNSSEC signing & validation enforcement
  - Unauthenticated dynamic DNS updates & insecure ADIDNS ACLs
  - LLMNR / NBT-NS / mDNS name-resolution poisoning exposure & DnsAdmins hygiene
  - DNS Response Rate Limiting (RRL) & analytical query logging
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity


def audit_advanced_dns_security(
    dns_records: List[Dict[str, Any]],
    ad_data: Optional[Dict[str, Any]] = None,
) -> List[Finding]:
    """Audit enterprise DNS, ADIDNS, DNSSEC, and name-resolution poisoning posture."""
    findings: List[Finding] = []
    if not dns_records:
        return findings

    ts = datetime.now(timezone.utc).isoformat()
    for rec in dns_records:
        if not isinstance(rec, dict):
            continue
        host = str(rec.get("hostname") or rec.get("host") or rec.get("zone") or "dns-server")
        dns_issues = 0

        # 1. DNSSEC signing / validation
        if rec.get("dnssec_enabled") is False or rec.get("dnssec_validation") is False:
            dns_issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-DNS-001",
                    title="DNSSEC Zone Signing or Resolver Validation Disabled",
                    category="TIRnet Advanced DNS Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"DNS server/zone '{host}' lacks DNSSEC signing ({rec.get('dnssec_enabled')}) or validation ({rec.get('dnssec_validation')}), increasing spoofing risk (CWE-345).",
                    evidence={"hostname": host, **rec, "detection_methods": ["dns_security_posture_audit"], "cwe": "CWE-345", "cvss": 5.9, "timestamp_utc": ts},
                    remediation="Enable DNSSEC validation on internal recursive resolvers and sign authoritative internal/external zones.",
                )
            )

        # 2. Unauthenticated Dynamic DNS / ADIDNS wildcards & ACLs
        dyn_upd = str(rec.get("dynamic_updates") or "").strip().lower()
        if dyn_upd in ("nonsecure_and_secure", "unauthenticated", "insecure") or rec.get("adidns_wildcard_create_allowed") is True or rec.get("adidns_low_priv_write") is True:
            dns_issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-DNS-002",
                    title="Insecure Dynamic DNS Updates or Permissive ADIDNS Record Creation",
                    category="TIRnet Advanced DNS Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"DNS zone/server '{host}' allows non-secure dynamic updates ('{dyn_upd}') or permissive ADIDNS record/wildcard creation (CWE-284).",
                    evidence={"hostname": host, "dynamic_updates": dyn_upd, "adidns_wildcard_create_allowed": rec.get("adidns_wildcard_create_allowed"), "detection_methods": ["adidns_posture_audit"], "cwe": "CWE-284", "cvss": 8.1, "timestamp_utc": ts},
                    remediation="Enforce 'Secure only' dynamic updates, restrict ADIDNS CreateChild/Write permissions, and monitor wildcard '*' or WPAD record creation.",
                )
            )

        # 3. LLMNR / NBT-NS / mDNS poisoning & DnsAdmins governance
        poison_prots = [p for p, flag in (("LLMNR", "llmnr_enabled"), ("NBT-NS", "nbtns_enabled"), ("mDNS", "mdns_enabled")) if rec.get(flag) is True]
        if poison_prots or rec.get("dnsadmins_non_tier0") is True:
            dns_issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-DNS-003",
                    title="Broadcast Name-Resolution Poisoning Exposure (LLMNR/NBT-NS/mDNS) or DnsAdmins Risk",
                    category="TIRnet Advanced DNS Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"Environment '{host}' has legacy broadcast resolution enabled ({', '.join(poison_prots) or 'none'}) or non-Tier-0 DnsAdmins membership (CWE-290).",
                    evidence={"hostname": host, "enabled_broadcast_protocols": poison_prots, "dnsadmins_non_tier0": rec.get("dnsadmins_non_tier0"), "detection_methods": ["name_resolution_poisoning_audit"], "cwe": "CWE-290", "cvss": 8.0, "timestamp_utc": ts},
                    remediation="Disable LLMNR, NBT-NS, and mDNS via GPO/DHCP, block WPAD abuse, and treat DnsAdmins as a Tier-0 group.",
                )
            )

        # 4. Response Rate Limiting (RRL) & DNS Query Logging
        if rec.get("rrl_enabled") is False or rec.get("dns_logging_enabled") is False:
            dns_issues += 1
            findings.append(
                Finding(
                    check_id="TIRNET-DNS-004",
                    title="DNS Response Rate Limiting (RRL) or Analytical Logging Disabled",
                    category="TIRnet Advanced DNS Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"DNS server '{host}' lacks Response Rate Limiting (rrl_enabled={rec.get('rrl_enabled')}) or analytical query logging (CWE-778).",
                    evidence={"hostname": host, "rrl_enabled": rec.get("rrl_enabled"), "dns_logging_enabled": rec.get("dns_logging_enabled"), "detection_methods": ["dns_security_posture_audit"], "cwe": "CWE-778", "cvss": 4.3, "timestamp_utc": ts},
                    remediation="Enable DNS Response Rate Limiting (Set-DnsServerResponseRateLimiting) and forward DNS Analytical/Audit logs to SIEM.",
                )
            )

        if dns_issues == 0:
            findings.append(
                Finding(
                    check_id="TIRNET-DNS-001",
                    title="Advanced DNS Security Posture Meets Baseline",
                    category="TIRnet Advanced DNS Security",
                    status=FindingStatus.VERIFIED_PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_asset=host,
                    summary=f"DNS host/zone '{host}' meets DNSSEC, secure dynamic update, LLMNR/NBT-NS disablement, and RRL/logging baselines.",
                    evidence={"hostname": host, "detection_methods": ["dns_security_posture_audit"], "timestamp_utc": ts},
                )
            )

    return findings
