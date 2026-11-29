"""
TIRtcp Assessment Comparison & Posture Delta Engine (Phase 3 - Domain 8)
Compares a baseline assessment JSON against a current assessment JSON to identify:
  - Newly discovered, resolved, and recurring findings
  - Executable/asset SHA-256 hash & version changes
  - Added/removed dependencies & network endpoint changes
  - Security posture improvement score
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple


def _finding_fingerprint(f: Dict[str, Any]) -> Tuple[str, str, str]:
    return (
        str(f.get("check_id") or ""),
        str(f.get("title") or ""),
        str(f.get("affected_asset") or ""),
    )


def compare_assessments(baseline_json: Path, current_json: Path) -> Dict[str, Any]:
    base = json.loads(baseline_json.read_text(encoding="utf-8"))
    curr = json.loads(current_json.read_text(encoding="utf-8"))

    base_fails = {
        _finding_fingerprint(f): f
        for f in base.get("findings", [])
        if f.get("status") in ("Fail", "Observation")
    }
    curr_fails = {
        _finding_fingerprint(f): f
        for f in curr.get("findings", [])
        if f.get("status") in ("Fail", "Observation")
    }

    new_keys = sorted(set(curr_fails) - set(base_fails))
    resolved_keys = sorted(set(base_fails) - set(curr_fails))
    recurring_keys = sorted(set(base_fails) & set(curr_fails))

    # Compare network endpoints from attack_surface_inventory if present
    base_eps = set(((base.get("attack_surface_inventory") or {}).get("network_endpoints") or []))
    curr_eps = set(((curr.get("attack_surface_inventory") or {}).get("network_endpoints") or []))

    # Compare binary/asset hashes if present in evidence or metadata
    base_hashes = base.get("asset_hashes") or {}
    curr_hashes = curr.get("asset_hashes") or {}
    hash_changes = [
        {"asset": k, "old_sha256": base_hashes.get(k), "new_sha256": curr_hashes.get(k)}
        for k in sorted(set(base_hashes) | set(curr_hashes))
        if base_hashes.get(k) != curr_hashes.get(k)
    ]

    old_score = base.get("risk_score") if base.get("risk_score") is not None else 0
    new_score = curr.get("risk_score") if curr.get("risk_score") is not None else 0
    delta = old_score - new_score  # Positive delta = posture improved

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_report": str(baseline_json),
        "current_report": str(current_json),
        "posture_summary": {
            "baseline_risk_score": old_score,
            "current_risk_score": new_score,
            "risk_score_improvement": delta,
            "posture_trend": "IMPROVED" if delta > 0 else ("REGRESSED" if delta < 0 else "UNCHANGED"),
            "newly_discovered_count": len(new_keys),
            "resolved_count": len(resolved_keys),
            "recurring_count": len(recurring_keys),
        },
        "newly_discovered": [
            {"check_id": k[0], "title": k[1], "affected_asset": k[2], "severity": curr_fails[k].get("severity")}
            for k in new_keys
        ],
        "resolved_vulnerabilities": [
            {"check_id": k[0], "title": k[1], "affected_asset": k[2], "severity": base_fails[k].get("severity")}
            for k in resolved_keys
        ],
        "recurring_vulnerabilities": [
            {"check_id": k[0], "title": k[1], "affected_asset": k[2], "severity": curr_fails[k].get("severity")}
            for k in recurring_keys
        ],
        "network_endpoint_changes": {
            "added": sorted(curr_eps - base_eps),
            "removed": sorted(base_eps - curr_eps),
        },
        "binary_hash_changes": hash_changes,
    }
