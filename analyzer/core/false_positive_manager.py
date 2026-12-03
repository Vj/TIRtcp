from __future__ import annotations

"""
TIRtcp False Positive & Suppression Governance Engine (M23 - v4.2.0)
- Exact and semantic duplicate detection across assessment findings.
- False-positive & accepted-risk suppression tracking with mandatory justification & assessor validation.
- Time-bound suppression expiry enforcement (expired waivers automatically reactivate).
- Automatic reopening when previously resolved/closed findings reappear.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Finding, FindingStatus

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    txt = str(raw).strip()
    if not txt:
        return None
    if txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(txt)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def detect_and_mark_duplicates(
    findings: List[Finding],
    deduplicate: bool = True,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Detect exact (check_id + normalized asset + status) and semantic (normalized title + asset)
    duplicates. Preserves provenance of merged duplicates.
    """
    seen_exact: Dict[Tuple[str, str, str], Finding] = {}
    seen_semantic: Dict[Tuple[str, str], Finding] = {}
    kept: List[Finding] = []
    exact_dups = 0
    semantic_dups = 0

    for f in findings or []:
        if not isinstance(f.evidence, dict):
            f.evidence = {}
        st_val = str(getattr(f.status, "value", f.status))
        norm_asset = str(f.affected_asset or "").strip().lower()
        exact_key = (str(f.check_id).strip().upper(), norm_asset, st_val.strip().lower())
        sem_key = (" ".join(str(f.title or "").lower().split()), norm_asset)

        if exact_key in seen_exact:
            exact_dups += 1
            primary = seen_exact[exact_key]
            dup_list = primary.evidence.setdefault("duplicate_sources", [])
            dup_list.append({"check_id": f.check_id, "title": f.title, "match_type": "exact"})
            primary.evidence["duplicate_analysis"] = {
                "is_duplicate": False,
                "duplicate_count": len(dup_list),
                "merged_sources": dup_list,
            }
            if not deduplicate:
                f.evidence["duplicate_analysis"] = {
                    "is_duplicate": True,
                    "duplicate_of": primary.check_id,
                    "match_type": "exact",
                }
                kept.append(f)
            continue

        if sem_key in seen_semantic and st_val.strip().lower() == "fail":
            semantic_dups += 1
            primary = seen_semantic[sem_key]
            dup_list = primary.evidence.setdefault("duplicate_sources", [])
            dup_list.append({"check_id": f.check_id, "title": f.title, "match_type": "semantic"})
            primary.evidence["duplicate_analysis"] = {
                "is_duplicate": False,
                "duplicate_count": len(dup_list),
                "merged_sources": dup_list,
            }
            if not deduplicate:
                f.evidence["duplicate_analysis"] = {
                    "is_duplicate": True,
                    "duplicate_of": primary.check_id,
                    "match_type": "semantic",
                }
                kept.append(f)
            continue

        seen_exact[exact_key] = f
        if st_val.strip().lower() == "fail":
            seen_semantic[sem_key] = f
        f.evidence.setdefault("duplicate_analysis", {
            "is_duplicate": False,
            "duplicate_count": 0,
            "merged_sources": [],
        })
        kept.append(f)

    return kept, {
        "input_count": len(findings or []),
        "output_count": len(kept),
        "exact_duplicates_detected": exact_dups,
        "semantic_duplicates_detected": semantic_dups,
    }


def apply_false_positive_governance(
    findings: List[Finding],
    triage_decisions: Optional[List[Dict[str, Any]]] = None,
    triage_json_path: Optional[Path] = None,
    prior_lifecycle: Optional[Dict[str, Dict[str, Any]]] = None,
    now_utc: Optional[datetime] = None,
    require_assessor: bool = True,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Apply validated false-positive/risk-acceptance suppressions with justification & expiry,
    and automatically reopen findings that were previously resolved/closed when they reappear.
    """
    eval_time = now_utc or datetime.now(timezone.utc)
    if eval_time.tzinfo is None:
        eval_time = eval_time.replace(tzinfo=timezone.utc)

    raw_decisions: List[Dict[str, Any]] = list(triage_decisions or [])
    if triage_json_path and Path(triage_json_path).exists():
        loaded = json.loads(Path(triage_json_path).read_text(encoding="utf-8-sig", errors="replace"))
        items = loaded.get("decisions", loaded) if isinstance(loaded, dict) else loaded
        for d in items or []:
            if isinstance(d, dict):
                raw_decisions.append(d)

    lookup: Dict[str, Dict[str, Any]] = {}
    for d in raw_decisions:
        if d.get("check_id"):
            lookup[f"{str(d['check_id']).strip()}::{str(d.get('affected_asset', '*')).strip()}"] = d

    stats: Dict[str, Any] = {
        "total_reviewed": len(findings or []),
        "suppressed_false_positive": 0,
        "accepted_risk": 0,
        "rejected_invalid_suppression": 0,
        "expired_suppressions": 0,
        "reopened_count": 0,
        "reopened_findings": [],
        "suppression_records": [],
    }

    for f in findings or []:
        if not isinstance(f.evidence, dict):
            f.evidence = {}

        fp_key = f"{f.check_id}::{f.affected_asset}"
        st_lower = str(getattr(f.status, "value", f.status)).strip().lower()

        # 1. Check automatic reopening of previously resolved/closed findings
        prior = (prior_lifecycle or {}).get(fp_key)
        if prior and st_lower == "fail":
            prev_state = str(prior.get("state") or "").upper()
            if prev_state in ("RESOLVED", "VERIFIED_CLOSED", "CLOSED"):
                f.evidence["lifecycle"] = {
                    "state": "REOPENED",
                    "previous_state": prev_state,
                    "reopened_utc": eval_time.isoformat(),
                    "reopen_reason": f"Finding reappeared as Fail after prior {prev_state} status.",
                }
                stats["reopened_count"] += 1
                stats["reopened_findings"].append(fp_key)

        # 2. Evaluate suppression / false-positive decision
        dec = lookup.get(fp_key) or lookup.get(f"{f.check_id}::*")
        if not dec:
            if "lifecycle" not in f.evidence:
                f.evidence["lifecycle"] = {
                    "state": "OPEN" if st_lower == "fail" else "CLOSED",
                    "updated_utc": eval_time.isoformat(),
                }
            continue

        action = str(dec.get("decision") or "").strip().lower()
        justification = str(dec.get("justification") or dec.get("reason") or "").strip()
        assessor = str(dec.get("assessor") or dec.get("reviewer") or "").strip()
        validated_utc = str(dec.get("validated_utc") or eval_time.isoformat())
        expires_raw = dec.get("expires_utc")
        expires_dt = _parse_iso_utc(expires_raw)

        # Fail-closed validation: require justification and (when strict) assessor identity
        if action in ("false_positive", "suppressed", "accepted_risk"):
            if not justification or (require_assessor and not assessor):
                stats["rejected_invalid_suppression"] += 1
                rec = {
                    "check_id": f.check_id,
                    "affected_asset": f.affected_asset,
                    "decision": action,
                    "status": "REJECTED_MISSING_GOVERNANCE",
                    "assessor": assessor or None,
                    "justification": justification or None,
                    "reason": "Suppression requires non-empty justification and assessor validation.",
                }
                f.evidence["triage"] = rec
                stats["suppression_records"].append(rec)
                continue

            if expires_dt is not None and expires_dt <= eval_time:
                stats["expired_suppressions"] += 1
                rec = {
                    "check_id": f.check_id,
                    "affected_asset": f.affected_asset,
                    "decision": action,
                    "status": "EXPIRED",
                    "assessor": assessor or "unassigned",
                    "justification": justification,
                    "validated_utc": validated_utc,
                    "expires_utc": expires_dt.isoformat(),
                    "reopened_on_expiry": st_lower == "fail",
                }
                f.evidence["triage"] = rec
                if st_lower == "fail":
                    f.evidence["lifecycle"] = {
                        "state": "REOPENED",
                        "previous_state": "SUPPRESSED",
                        "reopened_utc": eval_time.isoformat(),
                        "reopen_reason": f"Suppression expired on {expires_dt.isoformat()}.",
                    }
                    stats["reopened_count"] += 1
                    stats["reopened_findings"].append(fp_key)
                stats["suppression_records"].append(rec)
                continue

            # Valid active suppression
            eff_assessor = assessor or "security-assessor"
            rec = {
                "check_id": f.check_id,
                "affected_asset": f.affected_asset,
                "decision": action,
                "status": "ACTIVE",
                "assessor": eff_assessor,
                "reviewer": eff_assessor,
                "assessor_validated": bool(assessor),
                "justification": justification,
                "reason": justification,
                "validated_utc": validated_utc,
                "expires_utc": expires_dt.isoformat() if expires_dt else None,
            }
            f.evidence["triage"] = rec
            f.status = FindingStatus.OBSERVATION
            f.evidence["lifecycle"] = {
                "state": "SUPPRESSED_FP" if action in ("false_positive", "suppressed") else "ACCEPTED_RISK",
                "updated_utc": eval_time.isoformat(),
                "expires_utc": rec["expires_utc"],
            }
            if action in ("false_positive", "suppressed"):
                stats["suppressed_false_positive"] += 1
            else:
                stats["accepted_risk"] += 1
            stats["suppression_records"].append(rec)

    return findings, stats
