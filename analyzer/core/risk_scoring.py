from __future__ import annotations

"""
TIRtcp Advanced Contextual Risk Scoring Engine (M24 - v4.2.0)
Computes deterministic per-finding and engagement-level risk scores incorporating:
  1. Asset criticality
  2. CVSS base score
  3. Exploitability evidence (KEV, EPSS, AD attack paths, active protocol/PoC evidence)
  4. Network exposure
  5. Confidence & M21 validation classification
  6. Business impact
  7. Compensating controls (bounded reduction)
"""

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from analyzer.core.schema import Finding

DEFAULT_RISK_MODEL_PATH = Path("config/tirnet_risk_model.yaml")

DEFAULT_RISK_CONFIG: Dict[str, Any] = {
    "severity_base_cvss": {
        "critical": 9.5,
        "high": 7.8,
        "medium": 5.3,
        "low": 3.1,
        "info": 0.0,
    },
    "asset_criticality_multipliers": {
        "critical": 1.35,
        "tier0": 1.35,
        "high": 1.20,
        "medium": 1.00,
        "low": 0.80,
        "unknown": 1.00,
    },
    "network_exposure_multipliers": {
        "external": 1.30,
        "dmz": 1.20,
        "routable_internal": 1.05,
        "internal": 1.00,
        "segmented": 0.85,
        "localhost": 0.70,
    },
    "confidence_weights": {
        "confirmed": 1.00,
        "probable": 0.85,
        "potential": 0.65,
    },
    "business_impact_multipliers": {
        "tier0_identity": 1.30,
        "financial_pii": 1.25,
        "production_service": 1.10,
        "workstation": 0.90,
        "unknown": 1.00,
    },
    "compensating_controls_reduction": {
        "mfa_enforced": 0.12,
        "network_segmentation": 0.10,
        "edr_monitored": 0.08,
        "privileged_access_workstation": 0.10,
        "smb_signing_enforced": 0.08,
        "ldap_channel_binding": 0.08,
        "max_total_reduction": 0.35,
    },
}


def load_risk_model(config_path: Path = DEFAULT_RISK_MODEL_PATH) -> Dict[str, Any]:
    p = Path(config_path)
    if not p.exists():
        return dict(DEFAULT_RISK_CONFIG)
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8-sig", errors="replace")) or {}
        model = data.get("risk_scoring") or {}
        merged = {k: dict(v) if isinstance(v, dict) else v for k, v in DEFAULT_RISK_CONFIG.items()}
        for k, v in model.items():
            if isinstance(v, dict) and isinstance(merged.get(k), dict):
                merged[k].update(v)
            else:
                merged[k] = v
        return merged
    except (OSError, yaml.YAMLError):
        return dict(DEFAULT_RISK_CONFIG)


def _index_assets(assets: Optional[List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    idx: Dict[str, Dict[str, Any]] = {}
    for a in assets or []:
        if not isinstance(a, dict):
            continue
        for key_field in ("ip", "hostname", "host", "name"):
            val = str(a.get(key_field) or "").strip().lower()
            if val:
                idx[val] = a
    return idx


def _resolve_cvss(finding: Finding, cfg: Dict[str, Any]) -> float:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    for key in ("cvss", "cvss_score", "cvss_v3"):
        raw = ev.get(key)
        if raw is not None and str(raw).strip() not in ("", "N/A"):
            try:
                return max(0.0, min(10.0, float(raw)))
            except (TypeError, ValueError):
                pass
    sev = str(getattr(finding.severity, "value", finding.severity) or "info").strip().lower()
    return float(cfg["severity_base_cvss"].get(sev, 0.0))


def _resolve_exploitability(finding: Finding, attack_paths: Optional[Dict[str, Any]]) -> Tuple[float, List[str]]:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    signals: List[str] = []
    factor = 1.00

    if ev.get("in_cisa_kev") or ev.get("kev"):
        signals.append("cisa_kev")
        factor += 0.20

    try:
        epss = float(ev.get("epss_score") or ev.get("epss") or 0.0)
        if epss >= 0.5:
            signals.append(f"high_epss({epss:.2f})")
            factor += 0.15
        elif epss >= 0.1:
            signals.append(f"moderate_epss({epss:.2f})")
            factor += 0.08
    except (TypeError, ValueError):
        pass

    if ev.get("exploit_available") or ev.get("poc_verified") or ev.get("active_exploit_evidence"):
        signals.append("exploit_poc_evidence")
        factor += 0.15

    cid = str(finding.check_id or "").upper()
    if any(tok in cid for tok in ("ADCS", "ACL", "NTLM", "KRB")) or ev.get("esc1_templates") or ev.get("relay_viable"):
        signals.append("identity_escalation_primitive")
        factor += 0.10

    tier0_cnt = int((attack_paths or {}).get("tier0_path_count") or 0)
    if tier0_cnt > 0 and cid.startswith("TIRAD-"):
        signals.append(f"tier0_attack_paths({tier0_cnt})")
        factor += 0.10

    if not signals:
        signals.append("baseline_configuration_exposure")
        factor = 0.95

    return round(min(1.35, factor), 3), signals


def _resolve_asset_criticality(
    finding: Finding,
    asset_idx: Dict[str, Dict[str, Any]],
) -> Tuple[str, float]:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    explicit = str(ev.get("asset_criticality") or "").strip().lower()
    if explicit:
        return explicit, 1.0

    asset_key = str(finding.affected_asset or "").strip().lower()
    meta = asset_idx.get(asset_key) or {}
    crit = str(meta.get("criticality") or "").strip().lower()
    if crit:
        return crit, 1.0

    role = str(meta.get("role") or "").strip().lower()
    if "domain controller" in role or role == "dc" or str(finding.check_id).upper().startswith("TIRAD-"):
        return "critical", 1.0
    if "server" in role or "database" in role:
        return "high", 1.0
    return "medium", 1.0


def _resolve_business_impact(finding: Finding, asset_crit: str) -> str:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    explicit = str(ev.get("business_impact") or "").strip().lower()
    if explicit:
        return explicit
    cid = str(finding.check_id or "").upper()
    if cid.startswith("TIRAD-"):
        return "tier0_identity"
    if asset_crit in ("critical", "tier0"):
        return "production_service"
    if asset_crit == "high":
        return "production_service"
    return "unknown"


def _resolve_confidence_weight(finding: Finding, cfg: Dict[str, Any]) -> Tuple[str, float]:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    val_cls = str(((ev.get("validation") or {}).get("classification")) or "").strip().lower()
    if val_cls in cfg["confidence_weights"]:
        return val_cls, float(cfg["confidence_weights"][val_cls])

    conf_raw = str(getattr(finding.confidence, "value", finding.confidence) or "medium").strip().lower()
    mapping = {"high": "confirmed", "medium": "probable", "low": "potential"}
    mapped = mapping.get(conf_raw, "probable")
    return mapped, float(cfg["confidence_weights"].get(mapped, 0.85))


def _risk_band(score_10: float) -> str:
    if score_10 >= 8.5:
        return "Critical"
    if score_10 >= 6.5:
        return "High"
    if score_10 >= 4.0:
        return "Medium"
    if score_10 > 0.0:
        return "Low"
    return "Informational"


def score_findings_advanced(
    findings: List[Finding],
    assets: Optional[List[Dict[str, Any]]] = None,
    attack_paths: Optional[Dict[str, Any]] = None,
    global_compensating_controls: Optional[List[str]] = None,
    config_path: Path = DEFAULT_RISK_MODEL_PATH,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Calculate multi-dimensional contextual risk scores for every finding and produce
    an engagement-wide risk summary.
    """
    cfg = load_risk_model(config_path)
    asset_idx = _index_assets(assets)
    comp_map = cfg["compensating_controls_reduction"]
    max_reduction = float(comp_map.get("max_total_reduction", 0.35))
    global_controls = [str(c).strip().lower() for c in (global_compensating_controls or []) if str(c).strip()]

    active_scores: List[float] = []
    prioritized: List[Dict[str, Any]] = []

    for f in findings or []:
        if not isinstance(f.evidence, dict):
            f.evidence = {}

        st = str(getattr(f.status, "value", f.status) or "").strip().lower()
        cvss = _resolve_cvss(f, cfg)
        asset_crit, _ = _resolve_asset_criticality(f, asset_idx)
        crit_mult = float(cfg["asset_criticality_multipliers"].get(asset_crit, 1.0))

        exposure = str(f.evidence.get("network_exposure") or "internal").strip().lower()
        exp_mult = float(cfg["network_exposure_multipliers"].get(exposure, 1.0))

        exploit_mult, exploit_signals = _resolve_exploitability(f, attack_paths)
        conf_label, conf_weight = _resolve_confidence_weight(f, cfg)

        biz_impact = _resolve_business_impact(f, asset_crit)
        biz_mult = float(cfg["business_impact_multipliers"].get(biz_impact, 1.0))

        local_controls = [str(c).strip().lower() for c in (f.evidence.get("compensating_controls") or []) if str(c).strip()]
        applied_controls = sorted(set(global_controls) | set(local_controls))
        raw_reduction = sum(float(comp_map.get(c, 0.05)) for c in applied_controls)
        eff_reduction = min(max_reduction, raw_reduction)

        if st != "fail":
            final_10 = 0.0
        else:
            raw_risk = cvss * crit_mult * exp_mult * exploit_mult * conf_weight * biz_mult
            mitigated = raw_risk * (1.0 - eff_reduction)
            final_10 = round(max(0.0, min(10.0, mitigated)), 2)

        final_100 = round(final_10 * 10.0, 1)
        band = _risk_band(final_10)

        risk_block = {
            "score_10": final_10,
            "score_100": final_100,
            "risk_band": band,
            "factors": {
                "cvss_base": cvss,
                "asset_criticality": asset_crit,
                "asset_criticality_multiplier": crit_mult,
                "network_exposure": exposure,
                "network_exposure_multiplier": exp_mult,
                "exploitability_multiplier": exploit_mult,
                "exploitability_signals": exploit_signals,
                "confidence_classification": conf_label,
                "confidence_weight": conf_weight,
                "business_impact": biz_impact,
                "business_impact_multiplier": biz_mult,
                "compensating_controls": applied_controls,
                "compensating_reduction": round(eff_reduction, 3),
            },
        }
        f.evidence["advanced_risk"] = risk_block

        if st == "fail":
            active_scores.append(final_10)
            prioritized.append({
                "check_id": f.check_id,
                "title": f.title,
                "affected_asset": f.affected_asset,
                "severity": str(getattr(f.severity, "value", f.severity)),
                "risk_score_10": final_10,
                "risk_score_100": final_100,
                "risk_band": band,
                "confidence_classification": conf_label,
                "compensating_controls": applied_controls,
            })

    prioritized.sort(key=lambda x: (-x["risk_score_10"], x["check_id"]))
    max_risk = max(active_scores) if active_scores else 0.0
    avg_risk = round(sum(active_scores) / len(active_scores), 2) if active_scores else 0.0
    total_risk_points = round(sum(active_scores), 2)

    summary = {
        "scored_findings_count": len(findings or []),
        "active_fail_count": len(active_scores),
        "max_finding_risk_10": max_risk,
        "average_fail_risk_10": avg_risk,
        "aggregate_risk_points": total_risk_points,
        "overall_risk_band": _risk_band(max_risk),
        "compensating_controls_applied": sorted(set(global_controls)),
        "top_prioritized_risks": prioritized[:15],
    }
    return findings, summary
