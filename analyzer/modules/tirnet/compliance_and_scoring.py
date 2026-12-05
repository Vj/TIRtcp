from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from analyzer.core.schema import Finding, FindingStatus, Severity

DEFAULT_COMPLIANCE_MAP = Path("config/tirnet_tirad_compliance_map.yaml")

SEVERITY_PENALTIES = {
    "critical": 18,
    "high": 10,
    "medium": 5,
    "low": 2,
    "info": 0,
}


def load_tirnet_compliance_map(map_path: Path = DEFAULT_COMPLIANCE_MAP) -> Dict[str, Dict[str, List[str]]]:
    """Load externalized TIRnet/TIRad compliance framework mappings."""
    p = Path(map_path)
    if not p.exists():
        return {}
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8-sig", errors="replace")) or {}
        raw = data.get("mappings") or {}
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def _resolve_mapping(check_id: str, mappings: Dict[str, Dict[str, List[str]]]) -> Dict[str, List[str]]:
    if check_id in mappings:
        return mappings[check_id]
    # Prefix-family fallback (e.g., TIRAD-LDAP-003 -> TIRAD-LDAP-001)
    m = re.match(r"^([A-Z]+-[A-Z]+)-\d+$", check_id)
    if m:
        family_key = f"{m.group(1)}-001"
        if family_key in mappings:
            return mappings[family_key]
    return {}


def enrich_findings_with_compliance(
    findings: List[Finding],
    map_path: Path = DEFAULT_COMPLIANCE_MAP,
) -> List[Finding]:
    """Attach ISO 27001:2022, CIS v8, CIS Win Server, NIST CSF 2.0, NIST 800-53, and MS Baselines to findings."""
    mappings = load_tirnet_compliance_map(map_path)
    if not mappings:
        return findings

    for f in findings:
        mapped = _resolve_mapping(f.check_id, mappings)
        if not mapped:
            continue
        if isinstance(f.evidence, dict):
            f.evidence["compliance_frameworks"] = mapped
        if hasattr(f, "compliance_support") and isinstance(f.compliance_support, list):
            flat_refs = [f"{fw.upper()}: {ctrl}" for fw, ctrls in mapped.items() for ctrl in ctrls]
            existing = set(str(x) for x in f.compliance_support)
            for ref in flat_refs:
                if ref not in existing:
                    f.compliance_support.append(ref)
    return findings


def _enum_lower(val: Any) -> str:
    return str(getattr(val, "value", val) or "").strip().lower()


def compute_infrastructure_score(findings: List[Finding]) -> Dict[str, Any]:
    """Compute transparent 0-100 internal infrastructure security posture score."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    pass_count = 0
    obs_count = 0
    penalty = 0

    for f in findings:
        st = _enum_lower(f.status)
        sev = _enum_lower(f.severity)
        if st == "fail":
            if sev in counts:
                counts[sev] += 1
            penalty += SEVERITY_PENALTIES.get(sev, 0)
        elif "pass" in st:
            pass_count += 1
        else:
            obs_count += 1

    score = max(0, 100 - penalty)
    if score >= 85 and counts["critical"] == 0:
        band = "Strong"
    elif score >= 65 and counts["critical"] == 0:
        band = "Moderate"
    elif score >= 40:
        band = "Elevated Risk"
    else:
        band = "Critical Risk"

    return {
        "score": score,
        "max_score": 100,
        "rating": band,
        "fail_by_severity": counts,
        "total_fail": sum(counts.values()),
        "total_pass": pass_count,
        "total_observation": obs_count,
        "total_findings": len(findings),
    }


def _finding_fingerprint(item: Any) -> str:
    if isinstance(item, dict):
        return f"{item.get('check_id', '')}::{item.get('affected_asset', '')}"
    return f"{getattr(item, 'check_id', '')}::{getattr(item, 'affected_asset', '')}"


def compare_auth_vs_unauth(
    unauth_findings: List[Any],
    auth_findings: List[Any],
) -> Dict[str, Any]:
    """Compare Authenticated vs. Unauthenticated findings to highlight credential-unlocked visibility."""
    unauth_map = {_finding_fingerprint(f): f for f in (unauth_findings or [])}
    auth_map = {_finding_fingerprint(f): f for f in (auth_findings or [])}

    only_auth_keys = sorted(set(auth_map.keys()) - set(unauth_map.keys()))
    common_keys = sorted(set(auth_map.keys()) & set(unauth_map.keys()))
    only_unauth_keys = sorted(set(unauth_map.keys()) - set(auth_map.keys()))

    def _summarize(item: Any) -> Dict[str, str]:
        if isinstance(item, dict):
            return {
                "check_id": str(item.get("check_id", "")),
                "title": str(item.get("title", "")),
                "severity": str(item.get("severity", "")),
                "status": str(item.get("status", "")),
                "affected_asset": str(item.get("affected_asset", "")),
            }
        return {
            "check_id": str(item.check_id),
            "title": str(item.title),
            "severity": str(getattr(item.severity, "value", item.severity)),
            "status": str(getattr(item.status, "value", item.status)),
            "affected_asset": str(item.affected_asset),
        }

    return {
        "unauthenticated_count": len(unauth_map),
        "authenticated_count": len(auth_map),
        "common_count": len(common_keys),
        "newly_exposed_with_credentials_count": len(only_auth_keys),
        "only_unauthenticated_count": len(only_unauth_keys),
        "newly_exposed_with_credentials": [_summarize(auth_map[k]) for k in only_auth_keys[:50]],
    }


def load_findings_from_json(path: Path) -> List[Dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
        if isinstance(data, dict):
            return list(data.get("findings") or [])
        if isinstance(data, list):
            return data
    except (OSError, ValueError):
        return []
    return []
