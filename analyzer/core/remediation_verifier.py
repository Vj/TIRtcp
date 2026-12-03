from __future__ import annotations

"""
TIRtcp Remediation Verification & Residual Risk Engine (M25 - v4.2.0)
- Before-and-after comparison across baseline and reassessment runs.
- Positive closure verification (requires Verified Pass evidence without conflict/staleness).
- Residual risk quantification (pre-remediation vs post-remediation & % reduction).
- Per-finding remediation lifecycle tracking.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Finding


def _norm_key(check_id: Any, affected_asset: Any) -> str:
    return f"{str(check_id or '').strip()}::{str(affected_asset or '').strip()}"


def _extract_prev_items(previous_report_json: Optional[Path], previous_findings: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    if previous_findings is not None:
        return [x for x in previous_findings if isinstance(x, dict)]
    if previous_report_json and Path(previous_report_json).exists():
        raw = json.loads(Path(previous_report_json).read_text(encoding="utf-8-sig", errors="replace"))
        if isinstance(raw, dict):
            return [x for x in (raw.get("findings") or []) if isinstance(x, dict)]
        if isinstance(raw, list):
            return [x for x in raw if isinstance(x, dict)]
    return []


def _risk_value(item: Any) -> float:
    if isinstance(item, dict):
        ev = item.get("evidence")
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except ValueError:
                ev = {}
        if isinstance(ev, dict) and isinstance(ev.get("advanced_risk"), dict):
            return float(ev["advanced_risk"].get("score_10") or 0.0)
        sev = str(item.get("severity") or "").strip().lower()
    else:
        ev = item.evidence if isinstance(item.evidence, dict) else {}
        if isinstance(ev.get("advanced_risk"), dict):
            return float(ev["advanced_risk"].get("score_10") or 0.0)
        sev = str(getattr(item.severity, "value", item.severity) or "").strip().lower()

    fallback = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
    return fallback.get(sev, 5.0)


def verify_remediation(
    current_findings: List[Finding],
    previous_report_json: Optional[Path] = None,
    previous_findings: Optional[List[Dict[str, Any]]] = None,
    now_utc: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    """
    Perform before-and-after remediation verification, closure checking, and residual risk scoring.
    Returns None if neither previous_report_json nor previous_findings is provided.
    """
    prev_items = _extract_prev_items(previous_report_json, previous_findings)
    if not prev_items and not (previous_report_json and Path(previous_report_json).exists()):
        return None

    eval_time = now_utc or datetime.now(timezone.utc)
    if eval_time.tzinfo is None:
        eval_time = eval_time.replace(tzinfo=timezone.utc)

    prev_fails: Dict[str, Dict[str, Any]] = {}
    for x in prev_items:
        st = str(x.get("status") or "").strip().lower()
        if st == "fail":
            cid = x.get("finding_id") or x.get("check_id") or ""
            asset = x.get("asset_details") or x.get("affected_asset") or ""
            prev_fails[_norm_key(cid, asset)] = x

    curr_by_key: Dict[str, Finding] = {}
    for f in current_findings or []:
        curr_by_key[_norm_key(f.check_id, f.affected_asset)] = f

    verified_closed: List[Dict[str, Any]] = []
    unverified_absence: List[Dict[str, Any]] = []
    still_open: List[Dict[str, Any]] = []
    partially_remediated: List[Dict[str, Any]] = []
    reopened: List[Dict[str, Any]] = []
    new_findings: List[Dict[str, Any]] = []
    tracking_records: List[Dict[str, Any]] = []

    baseline_risk_total = 0.0
    residual_risk_total = 0.0

    for key, prev_item in sorted(prev_fails.items()):
        prev_risk = _risk_value(prev_item)
        baseline_risk_total += prev_risk
        curr = curr_by_key.get(key)

        if curr is None:
            unverified_absence.append({
                "key": key,
                "check_id": prev_item.get("finding_id") or prev_item.get("check_id"),
                "affected_asset": prev_item.get("asset_details") or prev_item.get("affected_asset"),
                "closure_status": "UNVERIFIED_ABSENCE",
                "reason": "Prior failing check was not present in reassessment output; cannot verify closure.",
            })
            # Conservative residual risk: unverified absence retains 50% residual risk
            residual_risk_total += round(prev_risk * 0.5, 2)
            tracking_records.append({
                "key": key,
                "check_id": str(prev_item.get("finding_id") or prev_item.get("check_id") or ""),
                "affected_asset": str(prev_item.get("asset_details") or prev_item.get("affected_asset") or ""),
                "remediation_status": "UNVERIFIED_ABSENCE",
                "before_risk": prev_risk,
                "after_risk": round(prev_risk * 0.5, 2),
                "verified_utc": eval_time.isoformat(),
            })
            continue

        curr_st = str(getattr(curr.status, "value", curr.status) or "").strip().lower()
        curr_ev = curr.evidence if isinstance(curr.evidence, dict) else {}
        val_info = curr_ev.get("validation") or {}
        has_conflict = bool(val_info.get("conflict_detected"))
        is_stale = bool(val_info.get("is_stale"))
        curr_risk = _risk_value(curr)

        if curr_st == "verified pass" and not has_conflict and not is_stale:
            closure_status = "VERIFIED_CLOSED"
            verified_closed.append({
                "key": key,
                "check_id": curr.check_id,
                "affected_asset": curr.affected_asset,
                "before_status": "Fail",
                "after_status": "Verified Pass",
                "before_actual": prev_item.get("actual_result") or prev_item.get("summary"),
                "after_actual": curr_ev.get("actual_config") or curr.summary,
                "before_risk": prev_risk,
                "after_risk": 0.0,
            })
            after_r = 0.0
        elif curr_st == "verified pass" and (has_conflict or is_stale):
            closure_status = "PARTIAL_REMEDIATION_UNCONFIRMED"
            after_r = round(prev_risk * 0.5, 2)
            residual_risk_total += after_r
            partially_remediated.append({
                "key": key,
                "check_id": curr.check_id,
                "affected_asset": curr.affected_asset,
                "reason": "Reassessment passed but validation detected conflicting or stale evidence.",
                "before_risk": prev_risk,
                "after_risk": after_r,
            })
        elif curr_st == "fail":
            if curr_risk < prev_risk:
                closure_status = "PARTIALLY_REMEDIATED"
                partially_remediated.append({
                    "key": key,
                    "check_id": curr.check_id,
                    "affected_asset": curr.affected_asset,
                    "reason": f"Still Fail, risk reduced from {prev_risk} to {curr_risk}.",
                    "before_risk": prev_risk,
                    "after_risk": curr_risk,
                })
            else:
                closure_status = "STILL_OPEN"
                still_open.append({
                    "key": key,
                    "check_id": curr.check_id,
                    "affected_asset": curr.affected_asset,
                    "before_risk": prev_risk,
                    "after_risk": curr_risk,
                })
            after_r = curr_risk
            residual_risk_total += curr_risk
        else:
            # e.g. Observation (suppressed/accepted risk)
            closure_status = "SUPPRESSED_OR_OBSERVATION"
            after_r = round(prev_risk * 0.25, 2)
            residual_risk_total += after_r
            partially_remediated.append({
                "key": key,
                "check_id": curr.check_id,
                "affected_asset": curr.affected_asset,
                "reason": f"Transitioned to {curr.status.value}; residual governance exposure retained.",
                "before_risk": prev_risk,
                "after_risk": after_r,
            })

        curr_ev["remediation_state"] = {
            "status": closure_status,
            "before_status": "Fail",
            "after_status": str(getattr(curr.status, "value", curr.status)),
            "before_risk": prev_risk,
            "after_risk": after_r,
            "verified_utc": eval_time.isoformat(),
        }
        tracking_records.append({
            "key": key,
            "check_id": curr.check_id,
            "affected_asset": curr.affected_asset,
            "remediation_status": closure_status,
            "before_risk": prev_risk,
            "after_risk": after_r,
            "verified_utc": eval_time.isoformat(),
        })

    # Detect newly introduced or reopened failures not failing in baseline
    for key, curr in sorted(curr_by_key.items()):
        curr_st = str(getattr(curr.status, "value", curr.status) or "").strip().lower()
        if curr_st != "fail" or key in prev_fails:
            continue
        curr_ev = curr.evidence if isinstance(curr.evidence, dict) else {}
        curr_risk = _risk_value(curr)
        residual_risk_total += curr_risk
        lc_state = str((curr_ev.get("lifecycle") or {}).get("state") or "").upper()
        entry = {
            "key": key,
            "check_id": curr.check_id,
            "affected_asset": curr.affected_asset,
            "after_risk": curr_risk,
        }
        if lc_state == "REOPENED":
            reopened.append(entry)
            status_tag = "REOPENED"
        else:
            new_findings.append(entry)
            status_tag = "NEW_FAIL"
        curr_ev["remediation_state"] = {
            "status": status_tag,
            "before_status": "Not Failing",
            "after_status": "Fail",
            "before_risk": 0.0,
            "after_risk": curr_risk,
            "verified_utc": eval_time.isoformat(),
        }
        tracking_records.append({
            "key": key,
            "check_id": curr.check_id,
            "affected_asset": curr.affected_asset,
            "remediation_status": status_tag,
            "before_risk": 0.0,
            "after_risk": curr_risk,
            "verified_utc": eval_time.isoformat(),
        })

    baseline_risk_total = round(baseline_risk_total, 2)
    residual_risk_total = round(residual_risk_total, 2)
    if baseline_risk_total > 0:
        reduction_pct = round(max(-100.0, min(100.0, ((baseline_risk_total - residual_risk_total) / baseline_risk_total) * 100.0)), 1)
    else:
        reduction_pct = 100.0 if residual_risk_total == 0 else 0.0

    # Preserve v3.6.0 compatible top-level summary counts alongside v4.2.0 M25 fields
    resolved_legacy = sorted([x["key"] for x in verified_closed] + [x["key"] for x in unverified_absence])
    persistent_legacy = sorted([x["key"] for x in still_open])
    new_legacy = sorted([x["key"] for x in new_findings] + [x["key"] for x in reopened])

    return {
        "verified_utc": eval_time.isoformat(),
        "previous_report": str(previous_report_json) if previous_report_json else "database_prior_run",
        "previous_fail_count": len(prev_fails),
        "current_fail_count": sum(
            1 for f in (current_findings or [])
            if str(getattr(f.status, "value", f.status) or "").strip().lower() == "fail"
        ),
        "verified_closed_count": len(verified_closed),
        "unverified_absence_count": len(unverified_absence),
        "still_open_count": len(still_open),
        "partially_remediated_count": len(partially_remediated),
        "reopened_count": len(reopened),
        "new_fail_count": len(new_findings),
        "resolved_count": len(resolved_legacy),
        "persistent_count": len(persistent_legacy),
        "new_count": len(new_legacy),
        "resolved_findings": resolved_legacy[:50],
        "persistent_findings": persistent_legacy[:50],
        "new_findings": new_legacy[:50],
        "residual_risk": {
            "baseline_risk_points": baseline_risk_total,
            "residual_risk_points": residual_risk_total,
            "risk_reduction_pct": reduction_pct,
        },
        "verified_closed": verified_closed[:50],
        "unverified_absence": unverified_absence[:50],
        "still_open": still_open[:50],
        "partially_remediated": partially_remediated[:50],
        "reopened": reopened[:50],
        "new_failures": new_findings[:50],
        "tracking_records": tracking_records,
    }
