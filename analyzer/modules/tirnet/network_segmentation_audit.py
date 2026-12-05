from __future__ import annotations

"""
TIRnet Network Segmentation Assessment (M30 - v4.3.0)
Evaluates internal zone isolation, Tier-0/DC boundary enforcement, east-west
lateral-movement port exposure, and permissive firewall/ACL rules.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

LATERAL_PORTS = {135, 139, 445, 3389, 5985, 5986}
UNTRUSTED_ZONES = {"workstation", "user_vlan", "guest", "wifi", "dmz", "untrusted", "public"}
TIER0_ZONES = {"tier0", "dc", "domain_controller", "identity", "management"}


def audit_network_segmentation(
    assets: List[Dict[str, Any]],
    segmentation_data: Optional[Dict[str, Any]] = None,
) -> List[Finding]:
    """Assess network segmentation posture from zone reachability, firewall ACLs, and discovered assets."""
    seg = segmentation_data or {}
    if not seg and not any(a.get("zone") for a in (assets or [])):
        return []

    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()
    issues = 0

    # 1. Cross-zone reachability to Tier-0 / Domain Controllers
    paths = seg.get("cross_zone_paths") or []
    tier0_breaches: List[Dict[str, Any]] = []
    for p in paths:
        if not isinstance(p, dict):
            continue
        src_z = str(p.get("source_zone") or "").strip().lower()
        dst_z = str(p.get("dest_zone") or "").strip().lower()
        ports = {int(x) for x in (p.get("allowed_ports") or []) if str(x).isdigit()}
        exposed_admin = sorted(ports & (LATERAL_PORTS | {389, 636}))
        if src_z in UNTRUSTED_ZONES and dst_z in TIER0_ZONES and (exposed_admin or p.get("unrestricted")):
            tier0_breaches.append({
                "source_zone": p.get("source_zone"),
                "dest_zone": p.get("dest_zone"),
                "exposed_ports": exposed_admin,
            })

    if tier0_breaches:
        issues += 1
        findings.append(
            Finding(
                check_id="TIRNET-SEG-001",
                title="Missing Tier-0 / Domain Controller Network Segmentation Boundary",
                category="TIRnet Network Segmentation",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_asset="network-segmentation",
                summary=f"{len(tier0_breaches)} untrusted/workstation zone(s) have direct reachability to Tier-0/DC administrative ports (CWE-284).",
                evidence={"breaches": tier0_breaches[:20], "detection_methods": ["network_zone_matrix_audit"], "cwe": "CWE-284", "cvss": 9.0, "timestamp_utc": ts},
                remediation="Isolate Domain Controllers and Tier-0 servers into a restricted management VLAN allowing administrative ports strictly from Privileged Access Workstations (PAWs).",
            )
        )

    # 2. East-West lateral movement exposure across workstations / peers
    east_west_hosts: List[Dict[str, Any]] = []
    for a in assets or []:
        if not isinstance(a, dict):
            continue
        zone = str(a.get("zone") or "").strip().lower()
        role = str(a.get("role") or "").strip().lower()
        ports = {int(p) for p in (a.get("open_ports") or []) if str(p).isdigit()}
        lat = sorted(ports & LATERAL_PORTS)
        if (zone in UNTRUSTED_ZONES or "workstation" in role) and len(lat) >= 2:
            east_west_hosts.append({"host": a.get("hostname") or a.get("ip"), "zone": zone or role, "lateral_ports": lat})

    if seg.get("east_west_unrestricted") is True or east_west_hosts:
        issues += 1
        findings.append(
            Finding(
                check_id="TIRNET-SEG-002",
                title="Unrestricted East-West Lateral Movement Surface Between Endpoints",
                category="TIRnet Network Segmentation",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset="east-west-lateral-mesh",
                summary=f"Detected {len(east_west_hosts)} endpoint(s) with peer-to-peer lateral movement ports (SMB/RDP/WinRM/RPC) exposed without micro-segmentation (CWE-284).",
                evidence={"east_west_unrestricted": bool(seg.get("east_west_unrestricted")), "exposed_hosts": east_west_hosts[:25], "detection_methods": ["east_west_port_segmentation_audit"], "cwe": "CWE-284", "cvss": 8.0, "timestamp_utc": ts},
                remediation="Block peer-to-peer SMB (445), RDP (3389), WMI/RPC (135), and WinRM (5985) between workstations using Windows Firewall and VLAN/PVLAN ACLs.",
            )
        )

    # 3. Overly permissive firewall / ACL rules
    bad_rules: List[Dict[str, Any]] = []
    for rule in seg.get("firewall_rules") or []:
        if not isinstance(rule, dict):
            continue
        if str(rule.get("action") or "allow").lower() != "allow":
            continue
        src = str(rule.get("source") or "").strip().lower()
        dst = str(rule.get("destination") or "").strip().lower()
        port = str(rule.get("port") or "").strip().lower()
        if src in ("any", "0.0.0.0/0", "*") and (dst in ("any", "0.0.0.0/0", "*") or port in ("any", "*")):
            bad_rules.append(rule)

    if bad_rules:
        issues += 1
        findings.append(
            Finding(
                check_id="TIRNET-SEG-003",
                title="Overly Permissive Any-to-Any / Wildcard Network Firewall Rules",
                category="TIRnet Network Segmentation",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset="firewall-acl-policy",
                summary=f"Found {len(bad_rules)} permissive wildcard allow rule(s) undermining internal network segmentation (CWE-284).",
                evidence={"permissive_rules": bad_rules[:20], "detection_methods": ["firewall_acl_policy_audit"], "cwe": "CWE-284", "cvss": 7.5, "timestamp_utc": ts},
                remediation="Replace wildcard allow rules with explicit source/destination subnet and port least-privilege policies.",
            )
        )

    if issues == 0:
        findings.append(
            Finding(
                check_id="TIRNET-SEG-001",
                title="Network Segmentation & Tier-0 Isolation Controls Verified",
                category="TIRnet Network Segmentation",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset="network-segmentation",
                summary="Audited zone reachability, east-west endpoint exposure, and firewall rules; Tier-0 isolation and segmentation policies meet baseline.",
                evidence={"detection_methods": ["network_zone_matrix_audit"], "timestamp_utc": ts},
            )
        )

    return findings
