from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Set, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

DANGEROUS_RIGHTS = {
    "genericall": ("Critical", "Full control over target AD object including password reset, DACL edits, and group membership"),
    "writedacl": ("Critical", "Can grant self GenericAll or DCSync permissions on target AD object"),
    "writeowner": ("Critical", "Can take ownership of target AD object and modify its DACL"),
    "genericwrite": ("High", "Can modify object attributes such as SPNs, logon scripts, or RBCD msDS-AllowedToActOnBehalfOfOtherIdentity"),
    "allextendedrights": ("Critical", "Grants extended rights including ForceChangePassword and DCSync where applicable"),
    "user-force-change-password": ("High", "Can reset target account password without knowing current password"),
    "forcechangepassword": ("High", "Can reset target account password without knowing current password"),
    "ds-replication-get-changes-all": ("Critical", "Permits DCSync replication of directory secrets"),
}

EXPECTED_TIER0_PRINCIPALS = {
    "system",
    "nt authority\\system",
    "domain admins",
    "enterprise admins",
    "administrators",
    "builtin\\administrators",
    "enterprise domain controllers",
}


def _normalize_right(right: str) -> str:
    return right.strip().lower().replace(" ", "")


def _expand_nested_members(group_map: Dict[str, List[str]]) -> Dict[str, Set[str]]:
    """Resolve transitive nested group memberships safely with cycle protection."""
    resolved: Dict[str, Set[str]] = {}
    for grp in group_map:
        visited: Set[str] = set()
        queue: deque[str] = deque(group_map.get(grp) or [])
        while queue:
            member = queue.popleft()
            if member in visited:
                continue
            visited.add(member)
            if member in group_map:
                for sub in group_map[member]:
                    if sub not in visited:
                        queue.append(sub)
        resolved[grp] = visited
    return resolved


def audit_ad_acls(ad_data: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Finding]]:
    """
    Evaluate Active Directory object ACLs, nested group privilege exposure, and
    map confirmed effective permissions separately from potential escalation paths.
    """
    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()
    domain = str(ad_data.get("domain") or "unknown.domain")
    acl_entries = ad_data.get("acls") or []
    group_map = ad_data.get("group_memberships") or {}
    nested_resolved = _expand_nested_members(group_map)

    confirmed_effective: List[Dict[str, Any]] = []
    potential_paths: List[Dict[str, Any]] = []
    graph_edges: List[Dict[str, str]] = []

    for ace in acl_entries:
        if not isinstance(ace, dict):
            continue
        if str(ace.get("access_type", "Allow")).lower() != "allow":
            continue
        principal = str(ace.get("principal") or "").strip()
        target_obj = str(ace.get("target_object") or "").strip()
        raw_right = str(ace.get("right") or "").strip()
        norm_right = _normalize_right(raw_right)

        if not principal or not target_obj or principal.lower() in EXPECTED_TIER0_PRINCIPALS:
            continue
        if norm_right not in DANGEROUS_RIGHTS:
            continue

        risk_level, impact = DANGEROUS_RIGHTS[norm_right]
        inherited = bool(ace.get("is_inherited", False))
        target_tier0 = bool(ace.get("target_is_privileged", False)) or any(
            tok in target_obj.lower() for tok in ("domain admins", "enterprise admins", "krbtgt", "dc=", "adminsdholder")
        )

        entry = {
            "affected_ad_object": target_obj,
            "principal": principal,
            "permission": raw_right,
            "security_impact": impact,
            "risk_level": risk_level if target_tier0 else ("High" if risk_level == "Critical" else "Medium"),
            "is_inherited": inherited,
            "target_is_privileged": target_tier0,
            "validation_state": "confirmed_effective" if ace.get("effective_confirmed", True) else "potential_path_requires_validation",
            "recommended_action": f"Revoke '{raw_right}' for '{principal}' on '{target_obj}' unless explicitly approved under Tier-0 change control.",
        }

        if entry["validation_state"] == "confirmed_effective":
            confirmed_effective.append(entry)
        else:
            potential_paths.append(entry)

        graph_edges.append({"source": principal, "relation": raw_right, "target": target_obj})

        # Flag nested group members inheriting this dangerous right as potential escalation paths
        if principal in nested_resolved:
            for member in sorted(nested_resolved[principal]):
                if member.lower() not in EXPECTED_TIER0_PRINCIPALS and member not in group_map:
                    potential_paths.append({
                        "affected_ad_object": target_obj,
                        "principal": member,
                        "via_nested_group": principal,
                        "permission": raw_right,
                        "security_impact": f"Indirect {raw_right} via nested membership in '{principal}'",
                        "risk_level": "High" if target_tier0 else "Medium",
                        "validation_state": "potential_path_requires_validation",
                        "recommended_action": f"Review membership of '{member}' in '{principal}' and flatten nested privileged groups.",
                    })
                    graph_edges.append({"source": member, "relation": f"MemberOf:{principal}", "target": target_obj})

    if confirmed_effective:
        has_crit = any(e["risk_level"] == "Critical" for e in confirmed_effective)
        findings.append(
            Finding(
                check_id="TIRAD-ACL-001",
                title="Dangerous Active Directory Object Permissions (Confirmed Effective ACLs)",
                category="TIRad ACL & Privilege",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL if has_crit else Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=(
                    f"Identified {len(confirmed_effective)} confirmed dangerous AD ACL permission(s) "
                    f"(GenericAll/WriteDACL/WriteOwner/GenericWrite/ForceChangePassword) held by non-Tier-0 principals in '{domain}' (CWE-732)."
                ),
                evidence={
                    "domain": domain,
                    "confirmed_effective_acls": confirmed_effective[:30],
                    "cwe": "CWE-732",
                    "cvss": 9.1 if has_crit else 7.8,
                    "timestamp_utc": ts,
                },
                remediation="Remove excessive non-Tier-0 object-control ACEs, verify AdminSDHolder ACL hygiene, and enforce least-privilege delegation.",
            )
        )

    if potential_paths:
        findings.append(
            Finding(
                check_id="TIRAD-ACL-002",
                title="Potential Nested-Group / Indirect Privilege Escalation Paths Requiring Validation",
                category="TIRad ACL & Privilege",
                status=FindingStatus.OBSERVATION,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_asset=domain,
                summary=(
                    f"Mapped {len(potential_paths)} potential indirect/nested-group AD privilege path(s) in '{domain}' "
                    "for manual assessor validation (distinct from confirmed direct ACEs)."
                ),
                evidence={
                    "domain": domain,
                    "potential_paths": potential_paths[:30],
                    "attack_path_graph_edges": graph_edges[:50],
                    "cwe": "CWE-269",
                    "timestamp_utc": ts,
                },
                remediation="Audit nested group memberships and eliminate transitive privilege paths to Tier-0 accounts and OUs.",
            )
        )

    if not confirmed_effective and not potential_paths and acl_entries:
        findings.append(
            Finding(
                check_id="TIRAD-ACL-001",
                title="Active Directory ACL Posture Meets Baseline",
                category="TIRad ACL & Privilege",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Audited {len(acl_entries)} AD ACL entry(ies) in '{domain}'; no excessive non-Tier-0 control rights detected.",
                evidence={"domain": domain, "acls_audited": len(acl_entries), "timestamp_utc": ts},
            )
        )

    graph = {
        "domain": domain,
        "confirmed_count": len(confirmed_effective),
        "potential_path_count": len(potential_paths),
        "edges": graph_edges,
    }
    return graph, findings
