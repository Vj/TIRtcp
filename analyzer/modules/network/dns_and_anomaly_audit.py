"""
TIRtcp DNS Communication & Network Anomaly Dissector (Phase 2 - Domain 5)
Extracts DNS queries (UDP port 53) from PCAP captures to build a domain inventory
and flag high-entropy DGA / DNS-tunneling subdomains or plaintext Proxy-Authorization headers.
"""

from __future__ import annotations

import math
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.dev_remediation import build_developer_remediation_card
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity


def _label_entropy(label: str) -> float:
    if not label:
        return 0.0
    freq = {ch: label.count(ch) for ch in set(label)}
    n = len(label)
    return round(-sum((c / n) * math.log2(c / n) for c in freq.values()), 3)


def _parse_dns_qname(dns_payload: bytes) -> Optional[str]:
    if len(dns_payload) < 17:
        return None
    flags = struct.unpack(">H", dns_payload[2:4])[0]
    if flags & 0x8000:  # Response, not query
        return None
    idx = 12
    labels: List[str] = []
    while idx < len(dns_payload):
        ln = dns_payload[idx]
        if ln == 0:
            break
        if ln > 63 or idx + 1 + ln > len(dns_payload):
            return None
        labels.append(dns_payload[idx + 1 : idx + 1 + ln].decode("ascii", errors="ignore"))
        idx += 1 + ln
    return ".".join(labels) if len(labels) >= 2 else None


def audit_dns_and_network_anomalies(
    target_path: Path,
    mapper: ComplianceMapper,
    pcap_path: Optional[Path] = None,
) -> List[Finding]:
    if pcap_path is None or not pcap_path.exists() or not pcap_path.is_file():
        return []

    try:
        raw = pcap_path.read_bytes()
    except OSError:
        return []
    if len(raw) < 24:
        return []

    magic = struct.unpack("<I", raw[:4])[0]
    if magic not in (0xA1B2C3D4, 0xD4C3B2A1):
        return []
    endian = "<" if magic == 0xA1B2C3D4 else ">"

    offset = 24
    queried_domains: set[str] = set()
    suspicious_dns: List[Dict[str, Any]] = []
    proxy_auth_leak = False

    while offset + 16 <= len(raw):
        _, _, incl_len, _ = struct.unpack(f"{endian}IIII", raw[offset : offset + 16])
        offset += 16
        pkt = raw[offset : offset + incl_len]
        offset += incl_len
        if len(pkt) < 42:
            continue
        if b"Proxy-Authorization: Basic" in pkt:
            proxy_auth_leak = True
        eth_type = struct.unpack(">H", pkt[12:14])[0]
        if eth_type != 0x0800:
            continue
        ihl = (pkt[14] & 0x0F) * 4
        proto = pkt[23]
        if proto == 17 and len(pkt) >= 14 + ihl + 8:  # UDP
            src_port, dst_port = struct.unpack(">HH", pkt[14 + ihl : 14 + ihl + 4])
            if dst_port == 53 or src_port == 53:
                qname = _parse_dns_qname(pkt[14 + ihl + 8 :])
                if qname:
                    queried_domains.add(qname)
                    first_lbl = qname.split(".", 1)[0]
                    ent = _label_entropy(first_lbl)
                    if len(first_lbl) >= 40 or (len(first_lbl) >= 16 and ent >= 3.8):
                        suspicious_dns.append({"domain": qname, "subdomain_length": len(first_lbl), "entropy": ent})

    refs = mapper.resolve("TCP-NET-001")
    findings: List[Finding] = []

    if suspicious_dns:
        findings.append(
            Finding(
                check_id="TCP-NET-DNS-001",
                title=f"High-Entropy / Potential DNS Tunneling Queries Detected ({len(suspicious_dns)} query(s))",
                category="Network & Protocol Analysis",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_asset=str(pcap_path),
                summary="Captured DNS traffic contains unusually long or high-entropy subdomains indicative of DGA or DNS exfiltration.",
                evidence={
                    "suspicious_queries": suspicious_dns[:15],
                    "all_queried_domains": sorted(queried_domains)[:30],
                    "developer_remediation": build_developer_remediation_card("TCP-NET-DNS-001", suspicious_dns[0]["domain"]),
                },
                remediation="Enforce corporate DNS resolver policies and inspect anomalous outbound DNS traffic.",
                compliance_support=refs,
            )
        )

    if proxy_auth_leak:
        findings.append(
            Finding(
                check_id="TCP-NET-PRX-001",
                title="Cleartext Basic Proxy-Authorization Header Captured in Traffic",
                category="Network & Protocol Analysis",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(pcap_path),
                summary="Client transmitted Base64-encoded Proxy-Authorization credentials over an unencrypted HTTP tunnel.",
                evidence={"header_detected": "Proxy-Authorization: Basic [REDACTED]"},
                remediation="Use TLS-encrypted proxy connections (HTTPS proxy) or Kerberos/Negotiate authentication.",
                compliance_support=refs,
            )
        )

    return findings
