from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.modules.tirnet.db_middleware_audit import audit_database_and_middleware
from analyzer.modules.tirnet.discovery import discover_internal_assets, expand_target_specs
from analyzer.modules.tirnet.dns_security_audit import audit_advanced_dns_security
from analyzer.modules.tirnet.governance_and_profiles import TirnetCheckpointManager, enforce_scope_allowlist
from analyzer.modules.tirnet.live_service_probes import probe_discovered_services_live
from analyzer.modules.tirnet.network_segmentation_audit import audit_network_segmentation
from analyzer.modules.tirnet.ntlm_relay_audit import audit_ntlm_and_relay_exposure
from analyzer.modules.tirnet.remote_mgmt_audit import audit_remote_management_security
from analyzer.modules.tirnet.service_posture import audit_internal_service_posture
from analyzer.modules.tirnet.smb_audit import audit_smb_hosts
from analyzer.modules.tirnet.tls_internal_audit import audit_internal_tls
from analyzer.modules.tirnet.vuln_patch_audit import audit_internal_patches_and_eol
from analyzer.modules.tirnet.windows_endpoint_baseline import audit_windows_endpoint_baseline


def run_tirnet_assessment(
    target_specs: Optional[List[str]] = None,
    assessment_mode: str = "unauth",
    snapshot_json_path: Optional[Path] = None,
    timeout: float = 2.0,
    max_workers: int = 16,
    ldap_records: Optional[List[Dict[str, Any]]] = None,
    allowlist_cidrs: Optional[List[str]] = None,
    denylist_cidrs: Optional[List[str]] = None,
    max_hosts: int = 1024,
    ports: Optional[List[int]] = None,
    enable_live_service_probes: bool = True,
    checkpoint_path: Optional[Path] = None,
    segmentation_json_path: Optional[Path] = None,
) -> Tuple[Dict[str, Any], List[Finding]]:
    snap: Dict[str, Any] = {}
    if snapshot_json_path and Path(snapshot_json_path).exists():
        snap = json.loads(Path(snapshot_json_path).read_text(encoding="utf-8-sig", errors="replace"))

    all_findings: List[Finding] = []
    assets: List[Dict[str, Any]] = []
    smb_records: List[Dict[str, Any]] = []
    tls_records: List[Dict[str, Any]] = []
    blocked_targets: List[Dict[str, str]] = []
    skipped_resumed = 0

    ckpt = TirnetCheckpointManager(checkpoint_path) if checkpoint_path else None
    effective_specs = list(target_specs or [])

    if "assets" not in snap and effective_specs:
        expanded = expand_target_specs(effective_specs, max_hosts=max_hosts)
        permitted, blocked_targets = enforce_scope_allowlist(
            expanded, allowlist_cidrs=allowlist_cidrs, denylist_cidrs=denylist_cidrs, max_hosts=max_hosts
        )
        if ckpt:
            done = ckpt.completed_set()
            before = len(permitted)
            permitted = [h for h in permitted if h not in done]
            skipped_resumed = before - len(permitted)
        effective_specs = permitted
        if blocked_targets:
            all_findings.append(Finding(
                check_id="TIRNET-SCOPE-001",
                title="Out-of-Scope Targets Blocked by Authorization Guardrail",
                category="TIRnet Scope & Governance",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset="scope-guardrail",
                summary=f"Blocked {len(blocked_targets)} target(s) outside authorized allowlist/cap.",
                evidence={"blocked_sample": blocked_targets[:25]},
            ))

    try:
        assets, disc_findings = discover_internal_assets(
            target_specs=effective_specs,
            ports=ports,
            timeout=timeout,
            max_workers=max_workers,
            offline_assets=snap.get("assets") if "assets" in snap else None,
        )
        all_findings.extend(disc_findings)
    except Exception as exc:
        all_findings.append(Finding(
            check_id="TIRNET-ERR-DISC",
            title="TIRnet Discovery Module Error",
            category="TIRnet Internal Discovery",
            status=FindingStatus.OBSERVATION,
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            affected_asset="tirnet",
            summary=f"Discovery step failed safely: {type(exc).__name__}: {exc}",
            evidence={"error": str(exc)},
        ))

    try:
        smb_records, smb_findings = audit_smb_hosts(
            assets,
            offline_records=snap.get("smb") if "smb" in snap else None,
            timeout=timeout,
        )
        all_findings.extend(smb_findings)
    except Exception as exc:
        all_findings.append(Finding(
            check_id="TIRNET-ERR-SMB",
            title="TIRnet SMB Module Error",
            category="TIRnet SMB Security",
            status=FindingStatus.OBSERVATION,
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            affected_asset="tirnet",
            summary=f"SMB step failed safely: {type(exc).__name__}: {exc}",
            evidence={"error": str(exc)},
        ))

    try:
        tls_records, tls_findings = audit_internal_tls(
            assets,
            offline_records=snap.get("tls") if "tls" in snap else None,
            timeout=timeout,
        )
        all_findings.extend(tls_findings)
    except Exception as exc:
        all_findings.append(Finding(
            check_id="TIRNET-ERR-TLS",
            title="TIRnet TLS Module Error",
            category="TIRnet TLS & Encryption",
            status=FindingStatus.OBSERVATION,
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            affected_asset="tirnet",
            summary=f"TLS step failed safely: {type(exc).__name__}: {exc}",
            evidence={"error": str(exc)},
        ))

    try:
        ntlm_findings = audit_ntlm_and_relay_exposure(
            smb_records=smb_records,
            ldap_records=ldap_records if ldap_records is not None else snap.get("ldap"),
            ntlm_policies=snap.get("ntlm_policies"),
        )
        all_findings.extend(ntlm_findings)
    except Exception as exc:
        all_findings.append(Finding(
            check_id="TIRNET-ERR-NTLM",
            title="TIRnet NTLM Module Error",
            category="TIRnet NTLM & Relay Posture",
            status=FindingStatus.OBSERVATION,
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            affected_asset="tirnet",
            summary=f"NTLM step failed safely: {type(exc).__name__}: {exc}",
            evidence={"error": str(exc)},
        ))

    svc_records = list(snap.get("services") or [])
    if not svc_records and enable_live_service_probes and assets:
        try:
            svc_records = probe_discovered_services_live(assets, timeout=timeout)
        except (OSError, ValueError):
            svc_records = []
    if svc_records:
        all_findings.extend(audit_internal_service_posture(svc_records))

    if snap.get("host_inventories"):
        all_findings.extend(audit_internal_patches_and_eol(snap["host_inventories"]))
        all_findings.extend(audit_windows_endpoint_baseline(snap["host_inventories"]))

    if snap.get("endpoint_baselines"):
        all_findings.extend(audit_windows_endpoint_baseline(snap["endpoint_baselines"]))

    seg_data = snap.get("network_segmentation")
    if segmentation_json_path and Path(segmentation_json_path).exists():
        seg_raw = json.loads(Path(segmentation_json_path).read_text(encoding="utf-8-sig", errors="replace"))
        if isinstance(seg_raw, dict):
            seg_data = seg_raw.get("network_segmentation") if "network_segmentation" in seg_raw else seg_raw
    all_findings.extend(audit_network_segmentation(assets, seg_data))

    if snap.get("dns_security"):
        all_findings.extend(audit_advanced_dns_security(snap["dns_security"]))
    if snap.get("remote_management"):
        all_findings.extend(audit_remote_management_security(snap["remote_management"]))
    if snap.get("databases_middleware"):
        all_findings.extend(audit_database_and_middleware(snap["databases_middleware"]))

    if ckpt and effective_specs:
        ckpt.mark_completed(effective_specs)

    summary = {
        "module": "TIRnet",
        "assessment_mode": assessment_mode,
        "hosts_discovered": len([a for a in assets if a.get("reachable")]),
        "hosts_blocked_by_scope": len(blocked_targets),
        "hosts_skipped_from_checkpoint": skipped_resumed,
        "smb_hosts_assessed": len(smb_records),
        "tls_endpoints_assessed": len(tls_records),
        "services_probed": len(svc_records),
        "findings_count": len(all_findings),
        "assets": assets,
    }
    return summary, all_findings
