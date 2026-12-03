from __future__ import annotations

"""
TIRtcp Finding Validation Engine (M21 - v4.2.0)
- Validates findings using independent detection methods.
- Classifies findings into confirmed, probable, and potential.
- Identifies conflicting evidence across or within findings.
- Detects stale evidence exceeding configured age thresholds.
- Maintains append-only per-finding validation history.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus

DEFAULT_MAX_EVIDENCE_AGE_DAYS = 30

# Cross-module families where distinct check families corroborate the same asset exposure
CHECK_FAMILY_CORROBORATION: Dict[str, str] = {
    "TIRNET-SMB": "smb_transport",
    "TIRNET-NTLM": "ntlm_relay",
    "TIRAD-LDAP": "ldap_transport",
    "TIRAD-ACL": "ad_privilege",
    "TIRAD-ADCS": "adcs_privilege",
    "TIRAD-KRB": "kerberos_auth",
    "TIRAD-POSTURE": "ad_posture",
    "TIRAD-GPO": "gpo_baseline",
    "TIRNET-TLS": "tls_posture",
    "TIRNET-PATCH": "patch_eol",
    "TIRNET-SVC": "service_exposure",
}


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


def _check_family(check_id: str) -> str:
    parts = str(check_id or "").upper().split("-")
    prefix = "-".join(parts[:2]) if len(parts) >= 2 else str(check_id or "").upper()
    return CHECK_FAMILY_CORROBORATION.get(prefix, prefix.lower())


def _extract_detection_methods(finding: Finding, asset_families: Dict[str, set[str]]) -> List[str]:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    methods: List[str] = []

    def _add(val: Any) -> None:
        s = str(val or "").strip()
        if s and s not in methods:
            methods.append(s)

    for m in ev.get("detection_methods") or []:
        _add(m)
    _add(ev.get("detection_method"))
    _add(ev.get("probe_source"))
    _add(ev.get("collector"))
    _add(ev.get("source_module"))

    for corrob in ev.get("corroborated_by") or []:
        if isinstance(corrob, dict):
            _add(f"corroborated:{corrob.get('check_id') or corrob.get('title')}")
        else:
            _add(f"corroborated:{corrob}")

    # Cross-module corroboration on the same asset (e.g., SMB + NTLM relay or LDAP + ACL)
    asset_key = str(finding.affected_asset or "").strip().lower()
    own_fam = _check_family(finding.check_id)
    for fam in sorted(asset_families.get(asset_key, set())):
        if fam != own_fam:
            _add(f"cross_module:{fam}")

    if not methods and ev:
        _add(f"module:{own_fam}")
    return methods


def _detect_evidence_age(
    finding: Finding,
    now_utc: datetime,
    max_age_days: int,
) -> Tuple[bool, Optional[float], str]:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    ts_str = (
        ev.get("evidence_timestamp_utc")
        or ev.get("collected_utc")
        or ev.get("timestamp_utc")
        or finding.timestamp_utc
    )
    dt = _parse_iso_utc(ts_str)
    if dt is None:
        return False, None, str(ts_str or "")
    age_days = max(0.0, (now_utc - dt).total_seconds() / 86400.0)
    return age_days > float(max_age_days), round(age_days, 2), dt.isoformat()


def _detect_conflicts(findings: List[Finding]) -> Dict[int, List[Dict[str, Any]]]:
    """Identify contradictory statuses across findings and contradictory evidence flags within findings."""
    conflicts: Dict[int, List[Dict[str, Any]]] = {}

    # 1. Cross-finding conflict: same (check_id, normalized asset) with both Fail and Verified Pass
    by_key: Dict[Tuple[str, str], List[Tuple[int, Finding]]] = {}
    for idx, f in enumerate(findings):
        key = (str(f.check_id).strip().upper(), str(f.affected_asset).strip().lower())
        by_key.setdefault(key, []).append((idx, f))

    for key, entries in by_key.items():
        statuses = {
            str(getattr(f.status, "value", f.status)).strip().lower()
            for _, f in entries
        }
        if "fail" in statuses and "verified pass" in statuses:
            for idx, f in entries:
                conflicts.setdefault(idx, []).append({
                    "type": "cross_source_status_conflict",
                    "check_id": f.check_id,
                    "affected_asset": f.affected_asset,
                    "detail": "Same check_id and asset reported as both Fail and Verified Pass.",
                })

    # 2. Internal evidence contradiction
    for idx, f in enumerate(findings):
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        st = str(getattr(f.status, "value", f.status)).strip().lower()
        if ev.get("conflict_markers") or ev.get("contradicts"):
            conflicts.setdefault(idx, []).append({
                "type": "explicit_evidence_conflict",
                "check_id": f.check_id,
                "affected_asset": f.affected_asset,
                "detail": str(ev.get("conflict_markers") or ev.get("contradicts")),
            })
        exp_cfg = str(ev.get("expected_config") or "").strip()
        act_cfg = str(ev.get("actual_config") or "").strip()
        if st == "fail" and exp_cfg and act_cfg and exp_cfg.lower() == act_cfg.lower():
            conflicts.setdefault(idx, []).append({
                "type": "expected_equals_actual_on_fail",
                "check_id": f.check_id,
                "affected_asset": f.affected_asset,
                "detail": f"Status is Fail yet actual_config matches expected_config ('{act_cfg}').",
            })
        if st == "fail" and "SMB" in str(f.check_id).upper() and ev.get("signing_required") is True and ev.get("smbv1_supported") is False:
            conflicts.setdefault(idx, []).append({
                "type": "smb_property_contradiction",
                "check_id": f.check_id,
                "affected_asset": f.affected_asset,
                "detail": "SMB finding marked Fail while signing_required=True and smbv1_supported=False.",
            })

    return conflicts


def _classify_finding(
    finding: Finding,
    methods: List[str],
    conflict_detected: bool,
    is_stale: bool,
    age_days: Optional[float],
    max_age_days: int,
) -> Tuple[str, str]:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    conf_val = str(getattr(finding.confidence, "value", finding.confidence) or "").strip().lower()
    is_heuristic = bool(ev.get("heuristic_only") or ev.get("potential_only"))

    if conflict_detected:
        return "potential", "Downgraded to potential due to conflicting evidence across collectors or properties."

    if is_stale:
        if (age_days is not None and age_days > max_age_days * 2) or conf_val == "low":
            return "potential", f"Evidence is severely stale ({age_days}d > {max_age_days * 2}d); requires fresh verification."
        return "probable", f"Evidence is stale ({age_days}d > {max_age_days}d); downgraded from confirmed until re-collected."

    if len(methods) >= 2 and conf_val != "low":
        return "confirmed", f"Validated by {len(methods)} independent detection methods."

    if len(methods) == 1 and conf_val == "high" and not is_heuristic:
        return "confirmed", "Validated by high-confidence direct detection evidence."

    if conf_val in ("high", "medium") and len(methods) >= 1:
        return "probable", "Supported by single-source or heuristic evidence with moderate/high confidence."

    return "potential", "Single uncorroborated or low-confidence indicator; manual or secondary verification advised."


def validate_findings(
    findings: List[Finding],
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    prior_history: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    now_utc: Optional[datetime] = None,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Validate all findings using independent detection methods, classify into
    confirmed / probable / potential, detect conflicts and stale evidence, and
    maintain append-only validation history.
    """
    eval_time = now_utc or datetime.now(timezone.utc)
    if eval_time.tzinfo is None:
        eval_time = eval_time.replace(tzinfo=timezone.utc)

    # Index active fail/pass families per asset for cross-module corroboration
    asset_families: Dict[str, set[str]] = {}
    for f in findings or []:
        st = str(getattr(f.status, "value", f.status)).strip().lower()
        if st in ("fail", "verified pass"):
            asset_key = str(f.affected_asset or "").strip().lower()
            asset_families.setdefault(asset_key, set()).add(_check_family(f.check_id))

    conflicts_by_idx = _detect_conflicts(findings or [])
    counts = {"confirmed": 0, "probable": 0, "potential": 0}
    conflicted_count = 0
    stale_count = 0
    records: List[Dict[str, Any]] = []

    for idx, f in enumerate(findings or []):
        if not isinstance(f.evidence, dict):
            f.evidence = {}

        methods = _extract_detection_methods(f, asset_families)
        f_conflicts = conflicts_by_idx.get(idx, [])
        conflict_detected = len(f_conflicts) > 0
        is_stale, age_days, ev_ts = _detect_evidence_age(f, eval_time, max_evidence_age_days)

        classification, rationale = _classify_finding(
            f, methods, conflict_detected, is_stale, age_days, max_evidence_age_days
        )
        counts[classification] += 1
        if conflict_detected:
            conflicted_count += 1
        if is_stale:
            stale_count += 1

        fp_key = f"{f.check_id}::{f.affected_asset}"
        existing_hist = list(
            (f.evidence.get("validation") or {}).get("validation_history")
            or (prior_history or {}).get(fp_key)
            or []
        )
        history_entry = {
            "validated_utc": eval_time.isoformat(),
            "classification": classification,
            "method_count": len(methods),
            "independent_methods": methods,
            "conflict_detected": conflict_detected,
            "is_stale": is_stale,
            "evidence_age_days": age_days,
            "rationale": rationale,
        }
        existing_hist.append(history_entry)

        validation_block = {
            "classification": classification,
            "independent_methods": methods,
            "method_count": len(methods),
            "conflict_detected": conflict_detected,
            "conflicts": f_conflicts,
            "is_stale": is_stale,
            "evidence_age_days": age_days,
            "max_evidence_age_days": max_evidence_age_days,
            "evidence_timestamp_utc": ev_ts,
            "validated_utc": eval_time.isoformat(),
            "rationale": rationale,
            "validation_history": existing_hist[-25:],
        }
        f.evidence["validation"] = validation_block

        records.append({
            "check_id": f.check_id,
            "affected_asset": f.affected_asset,
            "fingerprint": f.fingerprint,
            "status": str(getattr(f.status, "value", f.status)),
            **validation_block,
        })

    summary = {
        "evaluated_utc": eval_time.isoformat(),
        "max_evidence_age_days": max_evidence_age_days,
        "total_findings": len(findings or []),
        "confirmed_count": counts["confirmed"],
        "probable_count": counts["probable"],
        "potential_count": counts["potential"],
        "conflicted_count": conflicted_count,
        "stale_count": stale_count,
        "records": records,
    }
    return findings, summary
