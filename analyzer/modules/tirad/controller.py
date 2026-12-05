from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.modules.tirad.ad_acl_audit import audit_ad_acls
from analyzer.modules.tirad.ad_posture_audit import audit_ad_posture
from analyzer.modules.tirad.adcs_advanced_audit import audit_advanced_adcs_posture
from analyzer.modules.tirad.adcs_audit import audit_adcs_posture
from analyzer.modules.tirad.entra_hybrid_audit import audit_entra_hybrid_posture
from analyzer.modules.tirad.gpo_sysvol_audit import audit_gpo_and_sysvol
from analyzer.modules.tirad.identity_lifecycle_audit import audit_identity_lifecycle
from analyzer.modules.tirad.kerberos_audit import audit_kerberos_posture
from analyzer.modules.tirad.ldap_audit import evaluate_ldap_records, probe_ldap_dc_live
from analyzer.modules.tirad.live_ad_collector import collect_live_ad_via_adsi


def run_tirad_assessment(
    dc_host: Optional[str] = None,
    domain: Optional[str] = None,
    assessment_mode: str = "unauth",
    offline_bundle_path: Optional[Path] = None,
    sysvol_dir: Optional[Path] = None,
    entra_snapshot_path: Optional[Path] = None,
    timeout: float = 2.5,
) -> Tuple[Dict[str, Any], List[Finding]]:
    """
    TIRad Controller: orchestrates LDAP, Kerberos, AD Posture, AD ACLs, ADCS (ESC1-ESC8),
    and GPO/SYSVOL audits across offline bundles or live domain environments.
    """
    ad_data: Dict[str, Any] = {"domain": domain or dc_host or "unknown.domain"}
    if offline_bundle_path:
        p = Path(offline_bundle_path)
        snap_file = p / "ad_snapshot.json" if p.is_dir() else p
        if snap_file.exists():
            ad_data = json.loads(snap_file.read_text(encoding="utf-8-sig", errors="replace"))
        else:
            return {"module": "TIRad", "error": "offline_bundle_missing"}, [
                Finding(
                    check_id="TIRAD-ERR-000",
                    title="TIRad Offline AD Bundle Not Found",
                    category="TIRad Directory Posture",
                    status=FindingStatus.OBSERVATION,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_asset=str(snap_file),
                    summary=f"Supplied --tirad-offline-bundle path does not exist: {snap_file}.",
                    evidence={"requested_path": str(snap_file)},
                )
            ]
    elif assessment_mode in ("auth", "active-validate") and (dc_host or domain):
        live_ad = collect_live_ad_via_adsi()
        if live_ad:
            ad_data.update(live_ad)

    if entra_snapshot_path and Path(entra_snapshot_path).exists():
        entra_raw = json.loads(Path(entra_snapshot_path).read_text(encoding="utf-8-sig", errors="replace"))
        if isinstance(entra_raw, dict):
            ad_data["entra_hybrid"] = entra_raw.get("entra_hybrid") if "entra_hybrid" in entra_raw else entra_raw

    all_findings: List[Finding] = []
    ldap_records: List[Dict[str, Any]] = list(ad_data.get("ldap") or [])

    # 1. LDAP / LDAPS checks
    try:
        if not ldap_records and dc_host:
            ldap_records.append(probe_ldap_dc_live(dc_host, timeout=timeout))
        all_findings.extend(evaluate_ldap_records(ldap_records))
    except Exception as exc:
        all_findings.append(Finding(
            check_id="TIRAD-ERR-LDAP",
            title="TIRad LDAP Module Error",
            category="TIRad LDAP Security",
            status=FindingStatus.OBSERVATION,
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            affected_asset=str(dc_host or ad_data.get("domain")),
            summary=f"LDAP step failed safely: {type(exc).__name__}: {exc}",
            evidence={"error": str(exc)},
        ))

    # 2. Kerberos, AD Posture, AD ACLs, ADCS (ESC1-ESC16), GPO/SYSVOL, Entra/Hybrid & Identity Lifecycle
    acl_graph: Dict[str, Any] = {}
    if offline_bundle_path or sysvol_dir or entra_snapshot_path or assessment_mode in ("auth", "active-validate"):
        for mod_id, mod_cat, fn in (
            ("TIRAD-ERR-KRB", "TIRad Kerberos Security", lambda: audit_kerberos_posture(ad_data)),
            ("TIRAD-ERR-POSTURE", "TIRad Directory Posture", lambda: audit_ad_posture(ad_data)),
            ("TIRAD-ERR-ADCS", "TIRad Certificate Services (ADCS)", lambda: audit_adcs_posture(ad_data)),
            ("TIRAD-ERR-ADCS-ADV", "TIRad Certificate Services (ADCS)", lambda: audit_advanced_adcs_posture(ad_data)),
            ("TIRAD-ERR-GPO", "TIRad Group Policy & SYSVOL", lambda: audit_gpo_and_sysvol(ad_data, sysvol_dir=sysvol_dir)),
            ("TIRAD-ERR-ENTRA", "TIRad Entra & Hybrid Identity", lambda: audit_entra_hybrid_posture(ad_data)),
            ("TIRAD-ERR-LIFE", "TIRad Identity Lifecycle", lambda: audit_identity_lifecycle(ad_data)),
        ):
            try:
                all_findings.extend(fn())
            except Exception as exc:
                all_findings.append(Finding(
                    check_id=mod_id,
                    title=f"{mod_cat} Module Error",
                    category=mod_cat,
                    status=FindingStatus.OBSERVATION,
                    severity=Severity.INFO,
                    confidence=Confidence.LOW,
                    affected_asset=str(ad_data.get("domain")),
                    summary=f"{mod_cat} step failed safely: {type(exc).__name__}: {exc}",
                    evidence={"error": str(exc)},
                ))
        try:
            acl_graph, acl_findings = audit_ad_acls(ad_data)
            all_findings.extend(acl_findings)
        except Exception as exc:
            all_findings.append(Finding(
                check_id="TIRAD-ERR-ACL",
                title="TIRad AD ACL Module Error",
                category="TIRad ACL & Privilege",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_asset=str(ad_data.get("domain")),
                summary=f"AD ACL step failed safely: {type(exc).__name__}: {exc}",
                evidence={"error": str(exc)},
            ))

    summary = {
        "module": "TIRad",
        "domain": ad_data.get("domain"),
        "assessment_mode": assessment_mode,
        "ldap_records": ldap_records,
        "acl_graph": acl_graph,
        "findings_count": len(all_findings),
    }
    return summary, all_findings
