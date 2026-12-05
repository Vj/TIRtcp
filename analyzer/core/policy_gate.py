from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from analyzer.core.schema import Finding

DEFAULT_POLICY_FILE = Path("config/tirnet_policy_gate.yaml")


def load_policy_definition(policy_name: str, policy_file: Path = DEFAULT_POLICY_FILE) -> Dict[str, Any]:
    p = Path(policy_file)
    if not p.exists():
        raise FileNotFoundError(f"Policy gate config not found: {p}")
    data = yaml.safe_load(p.read_text(encoding="utf-8-sig", errors="replace")) or {}
    policies = data.get("policies") or {}
    if policy_name not in policies:
        available = ", ".join(sorted(policies.keys()))
        raise ValueError(f"Unknown policy gate '{policy_name}'. Available: {available}")
    return dict(policies[policy_name])


def evaluate_policy_gate(
    policy_name: str,
    score_info: Dict[str, Any],
    findings: List[Finding],
    tier0_path_count: int = 0,
    policy_file: Path = DEFAULT_POLICY_FILE,
    enforce_fail_closed: bool = True,
) -> Dict[str, Any]:
    """Evaluate TIRnet/TIRad results against a named policy-as-code release threshold (fail-closed)."""
    try:
        pol = load_policy_definition(policy_name, policy_file=policy_file)
    except (FileNotFoundError, ValueError, yaml.YAMLError) as exc:
        if not enforce_fail_closed:
            raise
        return {
            "policy_name": policy_name,
            "description": "Fail-closed policy evaluation error",
            "evaluated_utc": datetime.now(timezone.utc).isoformat(),
            "passed": False,
            "exit_code": 2,
            "fail_closed_triggered": True,
            "metrics": {},
            "thresholds": {},
            "violations": [f"Fail-closed: {type(exc).__name__}: {exc}"],
        }

    if not isinstance(score_info, dict) or "score" not in score_info:
        return {
            "policy_name": policy_name,
            "description": str(pol.get("description") or ""),
            "evaluated_utc": datetime.now(timezone.utc).isoformat(),
            "passed": False,
            "exit_code": 2,
            "fail_closed_triggered": True,
            "metrics": {},
            "thresholds": pol,
            "violations": ["Fail-closed: score telemetry missing or malformed."],
        }

    sev = score_info.get("fail_by_severity") or {}
    actual_score = int(score_info.get("score", 0))
    actual_crit = int(sev.get("critical", 0))
    actual_high = int(sev.get("high", 0))

    failed_ids = sorted({
        str(f.check_id)
        for f in (findings or [])
        if str(getattr(f.status, "value", f.status) or "").strip().lower() == "fail"
    })

    violations: List[str] = []
    min_score = pol.get("min_score")
    if min_score is not None and actual_score < int(min_score):
        violations.append(f"Security score {actual_score} is below minimum threshold {int(min_score)}")

    max_crit = pol.get("max_critical")
    if max_crit is not None and actual_crit > int(max_crit):
        violations.append(f"Critical failure count {actual_crit} exceeds allowed maximum {int(max_crit)}")

    max_high = pol.get("max_high")
    if max_high is not None and actual_high > int(max_high):
        violations.append(f"High failure count {actual_high} exceeds allowed maximum {int(max_high)}")

    max_t0 = pol.get("max_tier0_paths")
    if max_t0 is not None and int(tier0_path_count) > int(max_t0):
        violations.append(f"Tier-0 attack path count {int(tier0_path_count)} exceeds allowed maximum {int(max_t0)}")

    blocked = [str(x) for x in (pol.get("blocked_check_ids") or [])]
    tripped_blocked = sorted(set(blocked) & set(failed_ids))
    if tripped_blocked:
        violations.append(f"Zero-tolerance check(s) failed: {', '.join(tripped_blocked)}")

    if pol.get("block_on_conflicted_or_stale"):
        flagged = [
            str(f.check_id)
            for f in (findings or [])
            if isinstance(f.evidence, dict) and (
                (f.evidence.get("validation") or {}).get("conflict_detected")
                or (f.evidence.get("validation") or {}).get("is_stale")
            )
        ]
        if flagged:
            violations.append(f"Fail-closed: conflicted or stale evidence detected on {', '.join(sorted(set(flagged))[:10])}")

    passed = len(violations) == 0
    return {
        "policy_name": policy_name,
        "description": str(pol.get("description") or ""),
        "evaluated_utc": datetime.now(timezone.utc).isoformat(),
        "passed": passed,
        "exit_code": 0 if passed else 2,
        "fail_closed_triggered": False,
        "metrics": {
            "score": actual_score,
            "critical_fail": actual_crit,
            "high_fail": actual_high,
            "tier0_attack_paths": int(tier0_path_count),
            "failed_check_ids": failed_ids,
        },
        "thresholds": pol,
        "violations": violations,
    }


def export_policy_gate_result(result: Dict[str, Any], out_path: Path) -> Path:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return p
