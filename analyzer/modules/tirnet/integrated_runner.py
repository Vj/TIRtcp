from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.distributed_coordinator import merge_worker_results
from analyzer.core.enterprise_manager import assign_engagement_to_client, upsert_central_assets
from analyzer.core.enterprise_workflow import create_or_get_workflow
from analyzer.core.evidence_intelligence import EvidenceRepository
from analyzer.core.false_positive_manager import apply_false_positive_governance, detect_and_mark_duplicates
from analyzer.core.finding_validator import DEFAULT_MAX_EVIDENCE_AGE_DAYS, validate_findings
from analyzer.core.policy_gate import evaluate_policy_gate, export_policy_gate_result
from analyzer.core.remediation_verifier import verify_remediation
from analyzer.core.risk_scoring import DEFAULT_RISK_MODEL_PATH, score_findings_advanced
from analyzer.core.schema import Finding
from analyzer.core.workspace_seal import seal_output_directory
from analyzer.modules.online_intel.threat_intel_feed import enrich_findings_with_threat_intel
from analyzer.modules.tirad.attack_path_engine import export_attack_path_artifacts
from analyzer.integrations.siem_exporter import (
    dispatch_webhook_alert,
    export_cef_file,
    export_leef_file,
    export_ocsf_file,
    export_sarif_file,
)
from analyzer.integrations.ticketing_connector import export_tickets_json
from analyzer.core.tir_database import (
    compare_latest_runs,
    export_trend_dashboard_html,
    get_latest_run_findings_for_remediation,
    get_prior_finding_lifecycle,
    get_prior_validation_history,
    record_assessment_run,
    record_v420_intelligence,
)
from analyzer.modules.tirad.controller import run_tirad_assessment
from analyzer.modules.tirnet.ollama_triage import run_local_ollama_triage
from analyzer.modules.tirnet.compliance_and_scoring import (
    compute_infrastructure_score,
    compare_auth_vs_unauth,
    enrich_findings_with_compliance,
    load_findings_from_json,
)
from analyzer.modules.tirnet.controller import run_tirnet_assessment
from analyzer.modules.tirnet.governance_and_profiles import load_assessment_profile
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
    tirad_sysvol_dir: Optional[Path] = None,
    entra_snapshot_json: Optional[Path] = None,
    segmentation_json: Optional[Path] = None,
    compare_unauth_json: Optional[Path] = None,
    profile_name: Optional[str] = None,
    allowlist_cidrs: Optional[List[str]] = None,
    resume_checkpoint: bool = False,
    triage_json: Optional[Path] = None,
    previous_report_json: Optional[Path] = None,
    enable_ai_triage: bool = False,
    ollama_url: str = "http://127.0.0.1:11434",
    ollama_model: str = "llama3.1:8b",
    history_db_path: Optional[Path] = None,
    webhook_url: Optional[str] = None,
    webhook_min_severity: str = "high",
    policy_gate_name: Optional[str] = None,
    seal_evidence: bool = False,
    seal_hmac_key: Optional[str] = None,
    evidence_max_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    evidence_repo_dir: Optional[Path] = None,
    export_evidence_zip: bool = False,
    risk_config_path: Optional[Path] = None,
    compensating_controls: Optional[List[str]] = None,
    strict_suppression: bool = False,
    client_id: str = "default",
    operator: str = "tirtcp",
    threat_intel_json: Optional[Path] = None,
    worker_result_paths: Optional[List[Path]] = None,
    ticket_provider: Optional[str] = None,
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

    if dc_host or tirad_offline_bundle or tirad_sysvol_dir or entra_snapshot_json:
        tirad_summary, ad_findings = run_tirad_assessment(
            dc_host=dc_host,
            domain=domain,
            assessment_mode=eff_mode,
            offline_bundle_path=tirad_offline_bundle,
            sysvol_dir=tirad_sysvol_dir,
            entra_snapshot_path=entra_snapshot_json,
            timeout=eff_timeout,
        )
        findings.extend(ad_findings)

    ckpt_path = (Path(out_dir) / "tirnet_tirad" / "tirnet_checkpoint.json") if resume_checkpoint else None
    if target_specs or tirnet_snapshot_json or segmentation_json:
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
            segmentation_json_path=segmentation_json,
        )
        findings.extend(net_findings)

    if not findings and not worker_result_paths:
        return {}, []

    tir_out = Path(out_dir) / "tirnet_tirad"
    tir_out.mkdir(parents=True, exist_ok=True)
    db_file = Path(history_db_path) if history_db_path else (tir_out / "tirtcp_history.db")

    dist_summary: Optional[Dict[str, Any]] = None
    if worker_result_paths:
        dist_findings, dist_summary = merge_worker_results(worker_result_paths, db_path=db_file)
        findings.extend(dist_findings)

    if not findings:
        return {}, []

    enrich_findings_with_compliance(findings)
    findings, threat_intel_summary = enrich_findings_with_threat_intel(findings, feed_path=threat_intel_json)
    findings, dup_stats = detect_and_mark_duplicates(findings, deduplicate=True)

    prior_lifecycle = get_prior_finding_lifecycle(db_file) if db_file.exists() else {}
    prior_val_hist = get_prior_validation_history(db_file) if db_file.exists() else {}
    prior_db_findings = get_latest_run_findings_for_remediation(db_file) if (db_file.exists() and not previous_report_json) else []

    findings, triage_stats = apply_false_positive_governance(
        findings,
        triage_json_path=triage_json,
        prior_lifecycle=prior_lifecycle,
        require_assessor=strict_suppression,
    )
    findings, validation_summary = validate_findings(
        findings,
        max_evidence_age_days=evidence_max_age_days,
        prior_history=prior_val_hist,
    )

    src_artifacts: List[Tuple[str, Path]] = []
    if tirnet_snapshot_json and Path(tirnet_snapshot_json).exists():
        src_artifacts.append(("TIRNET", Path(tirnet_snapshot_json)))
    if tirad_offline_bundle and Path(tirad_offline_bundle).exists():
        src_artifacts.append(("TIRAD", Path(tirad_offline_bundle)))
    if tirad_sysvol_dir and Path(tirad_sysvol_dir).is_file():
        src_artifacts.append(("TIRAD", Path(tirad_sysvol_dir)))

    ev_repo = EvidenceRepository(Path(evidence_repo_dir) if evidence_repo_dir else (tir_out / "evidence_repo"))
    evidence_stats = ev_repo.ingest_findings_evidence(
        findings,
        engagement_id=engagement_id,
        assessment_mode=eff_mode,
        source_artifacts=src_artifacts,
    )
    ev_bundle = ev_repo.export_evidence_bundle(
        out_json=tir_out / "evidence_intelligence_bundle.json",
        zip_path=(tir_out / "evidence_intelligence_bundle.zip") if export_evidence_zip else None,
        engagement_id=engagement_id,
    )

    ap_artifacts = export_attack_path_artifacts(tir_out, tirad_summary.get("acl_graph") if tirad_summary else None, findings)
    findings, advanced_risk_summary = score_findings_advanced(
        findings,
        assets=tirnet_summary.get("assets") or [],
        attack_paths=ap_artifacts["analysis"],
        global_compensating_controls=compensating_controls,
        config_path=Path(risk_config_path) if risk_config_path else DEFAULT_RISK_MODEL_PATH,
    )

    remediation_diff = verify_remediation(
        current_findings=findings,
        previous_report_json=previous_report_json,
        previous_findings=prior_db_findings if (not previous_report_json and prior_db_findings) else None,
    )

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

    ai_triage_result = None
    if enable_ai_triage:
        ai_triage_result = run_local_ollama_triage(
            findings,
            compute_infrastructure_score(findings),
            ollama_url=ollama_url,
            model=ollama_model,
        )

    v420_intel = {
        "validation_summary": {k: v for k, v in validation_summary.items() if k != "records"},
        "evidence_intelligence": {**evidence_stats, **ev_bundle},
        "false_positive_governance": {**dup_stats, **{k: v for k, v in triage_stats.items() if k != "suppression_records"}},
        "advanced_risk_summary": advanced_risk_summary,
        "remediation_verification": remediation_diff,
    }

    artifacts = export_tirnet_tirad_reports(
        out_dir=tir_out,
        engagement_id=engagement_id,
        scope=" | ".join(scope_parts) or "Internal Infrastructure",
        methodology=f"TIRnet/TIRad {eff_mode} mode (non-invasive read-only configuration & protocol assessment)",
        tirnet_summary=tirnet_summary,
        tirad_summary=tirad_summary,
        findings=findings,
        auth_comparison=auth_comp,
        ai_triage=ai_triage_result,
        v420_intel=v420_intel,
    )
    artifacts["ai_triage"] = ai_triage_result
    artifacts["triage_stats"] = triage_stats
    artifacts["duplicate_stats"] = dup_stats
    artifacts["validation_summary"] = validation_summary
    artifacts["evidence_intelligence"] = {**evidence_stats, **ev_bundle}
    artifacts["advanced_risk_summary"] = advanced_risk_summary
    artifacts["remediation_verification"] = remediation_diff

    val_p = tir_out / "validation_summary.json"
    val_p.write_text(json.dumps(validation_summary, indent=2, default=str), encoding="utf-8")
    artifacts["validation_summary_json"] = str(val_p)

    fp_p = tir_out / "false_positive_governance.json"
    fp_p.write_text(json.dumps({"duplicates": dup_stats, "governance": triage_stats}, indent=2, default=str), encoding="utf-8")
    artifacts["false_positive_governance_json"] = str(fp_p)

    risk_p = tir_out / "advanced_risk_summary.json"
    risk_p.write_text(json.dumps(advanced_risk_summary, indent=2, default=str), encoding="utf-8")
    artifacts["advanced_risk_summary_json"] = str(risk_p)

    artifacts["evidence_bundle_json"] = ev_bundle["bundle_json"]
    if "bundle_zip" in ev_bundle:
        artifacts["evidence_bundle_zip"] = ev_bundle["bundle_zip"]

    if remediation_diff:
        diff_p = tir_out / "remediation_verification.json"
        diff_p.write_text(json.dumps(remediation_diff, indent=2, default=str), encoding="utf-8")
        artifacts["remediation_verification_json"] = str(diff_p)

    run_id = record_assessment_run(
        db_path=db_file,
        engagement_id=engagement_id,
        scope=" | ".join(scope_parts) or "Internal Infrastructure",
        assessment_mode=eff_mode,
        score_info=artifacts["score"],
        assets=tirnet_summary.get("assets") or [],
        findings=findings,
        ai_triage=ai_triage_result,
    )
    assign_engagement_to_client(db_file, engagement_id=engagement_id, client_id=client_id, owner=operator)
    upsert_central_assets(db_file, tirnet_summary.get("assets") or [], client_id=client_id, run_id=run_id)
    create_or_get_workflow(db_file, engagement_id=engagement_id, client_id=client_id, assigned_assessor=operator)
    record_v420_intelligence(
        db_path=db_file,
        run_id=run_id,
        findings=findings,
        validation_summary=validation_summary,
        evidence_index=ev_repo.index,
        fp_stats=triage_stats,
        remediation_summary=remediation_diff,
    )
    trend_html = export_trend_dashboard_html(db_file, tir_out / "tirnet_trend_dashboard.html")
    artifacts["history_db"] = str(db_file)
    artifacts["db_run_id"] = run_id
    artifacts["client_id"] = client_id
    artifacts["threat_intel_summary"] = threat_intel_summary
    if dist_summary:
        artifacts["distributed_summary"] = dist_summary
    artifacts["db_run_delta"] = compare_latest_runs(db_file, run_id)
    artifacts["trend_dashboard_html"] = str(trend_html)
    cef_p = export_cef_file(findings, tir_out / "tirnet_tirad_findings.cef", engagement_id=engagement_id)
    sarif_p = export_sarif_file(findings, tir_out / "tirnet_tirad_findings.sarif", engagement_id=engagement_id)
    leef_p = export_leef_file(findings, tir_out / "tirnet_tirad_findings.leef", engagement_id=engagement_id)
    ocsf_p = export_ocsf_file(findings, tir_out / "tirnet_tirad_findings.ocsf.json", engagement_id=engagement_id, client_id=client_id)
    artifacts["cef_report"] = str(cef_p)
    artifacts["sarif_report"] = str(sarif_p)
    artifacts["leef_report"] = str(leef_p)
    artifacts["ocsf_report"] = str(ocsf_p)
    if ticket_provider:
        tkt_p = export_tickets_json(
            findings,
            tir_out / f"tickets_{ticket_provider}.json",
            provider=ticket_provider,
            engagement_id=engagement_id,
            client_id=client_id,
        )
        artifacts["tickets_export_json"] = str(tkt_p)
    if webhook_url:
        wh_ok, wh_msg, _ = dispatch_webhook_alert(
            webhook_url=webhook_url,
            engagement_id=engagement_id,
            score_info=artifacts["score"],
            findings=findings,
            min_severity=webhook_min_severity,
        )
        artifacts["webhook_status"] = {"delivered": wh_ok, "detail": wh_msg}
    artifacts["attack_paths_json"] = ap_artifacts["attack_paths_json"]
    artifacts["chokepoint_svg"] = ap_artifacts["chokepoint_svg"]
    artifacts["tier0_attack_path_count"] = ap_artifacts["analysis"]["tier0_path_count"]

    if policy_gate_name:
        pg_res = evaluate_policy_gate(
            policy_name=policy_gate_name,
            score_info=artifacts["score"],
            findings=findings,
            tier0_path_count=ap_artifacts["analysis"]["tier0_path_count"],
        )
        pg_path = export_policy_gate_result(pg_res, tir_out / "policy_gate_result.json")
        artifacts["policy_gate"] = pg_res
        artifacts["policy_gate_json"] = str(pg_path)

    if seal_evidence:
        seal_p = seal_output_directory(tir_out, engagement_id=engagement_id, hmac_key=seal_hmac_key)
        artifacts["seal_manifest"] = str(seal_p)

    return artifacts, findings
