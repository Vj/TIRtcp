from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Finding
from analyzer.modules.tirad.controller import run_tirad_assessment
from analyzer.modules.tirnet.compliance_and_scoring import (
    compare_auth_vs_unauth,
    enrich_findings_with_compliance,
    load_findings_from_json,
)
from analyzer.modules.tirnet.controller import run_tirnet_assessment
from analyzer.modules.tirnet.governance_and_profiles import (
    apply_triage_decisions,
    compute_remediation_verification,
    load_assessment_profile,
)
from analyzer.reporting.tirnet_tirad_report import export_tirnet_tirad_reports


def run_integrated_tirnet_tirad(
    engagement_id: str,
    out_dir: Path,
    assessment_mode: str = "unauth",
    target_specs: Optional[List[str]] = None,
    tirnet_snapshot_json: Optional[Path] = None,
    dc_host: Optional[str] = None,
    domain: Optional[str] = None,
    tirad_offline_bundle: Optional[Path] = None,
    compare_unauth_json: Optional[Path] = None,
    profile_name: Optional[str] = None,
    allowlist_cidrs: Optional[List[str]] = None,
    resume_checkpoint: bool = False,
    triage_json: Optional[Path] = None,
    previous_report_json: Optional[Path] = None,
    timeout: float = 2.0,
    max_workers: int = 16,
) -> Tuple[Dict[str, Any], List[Finding]]:
    prof = load_assessment_profile(profile_name) if profile_name else {}
    eff_mode = str(prof.get("assessment_mode") or assessment_mode)
    eff_workers = int(prof.get("max_workers") or max_workers)
    eff_timeout = float(prof.get("timeout_seconds") or timeout)
    eff_max_hosts = int(prof.get("max_hosts") or 1024)
    eff_ports = prof.get("ports") or None
    eff_live_svc = bool(prof.get("enable_live_service_probes", True))

    tirad_summary: Dict[str, Any] = {}
    tirnet_summary: Dict[str, Any] = {}
    findings: List[Finding] = []

    if dc_host or tirad_offline_bundle:
        tirad_summary, ad_findings = run_tirad_assessment(
            dc_host=dc_host,
            domain=domain,
            assessment_mode=eff_mode,
            offline_bundle_path=tirad_offline_bundle,
            timeout=eff_timeout,
        )
        findings.extend(ad_findings)

    ckpt_path = (Path(out_dir) / "tirnet_tirad" / "tirnet_checkpoint.json") if resume_checkpoint else None
    if target_specs or tirnet_snapshot_json:
        tirnet_summary, net_findings = run_tirnet_assessment(
            target_specs=target_specs or [],
            assessment_mode=eff_mode,
            snapshot_json_path=tirnet_snapshot_json,
            timeout=eff_timeout,
            max_workers=eff_workers,
            ldap_records=tirad_summary.get("ldap_records") if tirad_summary else None,
            allowlist_cidrs=allowlist_cidrs,
            max_hosts=eff_max_hosts,
            ports=eff_ports,
            enable_live_service_probes=eff_live_svc,
            checkpoint_path=ckpt_path,
        )
        findings.extend(net_findings)

    if not findings:
        return {}, []

    enrich_findings_with_compliance(findings)
    findings, triage_stats = apply_triage_decisions(findings, triage_json)
    remediation_diff = compute_remediation_verification(previous_report_json, findings)

    auth_comp = None
    if compare_unauth_json and Path(compare_unauth_json).exists():
        unauth_list = load_findings_from_json(Path(compare_unauth_json))
        auth_comp = compare_auth_vs_unauth(unauth_list, findings)

    scope_parts = []
    if profile_name:
        scope_parts.append(f"Profile: {profile_name}")
    if target_specs:
        scope_parts.append("Subnets/Hosts: " + ", ".join(target_specs))
    if tirnet_snapshot_json:
        scope_parts.append(f"TIRnet Snapshot: {tirnet_snapshot_json}")
    if domain or dc_host:
        scope_parts.append(f"AD Target: {domain or dc_host}")
    if tirad_offline_bundle:
        scope_parts.append(f"AD Offline Bundle: {tirad_offline_bundle}")

    artifacts = export_tirnet_tirad_reports(
        out_dir=Path(out_dir) / "tirnet_tirad",
        engagement_id=engagement_id,
        scope=" | ".join(scope_parts) or "Internal Infrastructure",
        methodology=f"TIRnet/TIRad {eff_mode} mode (non-invasive read-only configuration & protocol assessment)",
        tirnet_summary=tirnet_summary,
        tirad_summary=tirad_summary,
        findings=findings,
        auth_comparison=auth_comp,
    )
    artifacts["triage_stats"] = triage_stats
    artifacts["remediation_verification"] = remediation_diff
    if remediation_diff:
        diff_p = Path(out_dir) / "tirnet_tirad" / "remediation_verification.json"
        diff_p.write_text(json.dumps(remediation_diff, indent=2), encoding="utf-8")
        artifacts["remediation_verification_json"] = str(diff_p)
    return artifacts, findings
