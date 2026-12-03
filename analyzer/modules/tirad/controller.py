from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.modules.tirad.ad_acl_audit import audit_ad_acls
from analyzer.modules.tirad.ad_posture_audit import audit_ad_posture
from analyzer.modules.tirad.kerberos_audit import audit_kerberos_posture
from analyzer.modules.tirad.ldap_audit import evaluate_ldap_records, probe_ldap_dc_live


def run_tirad_assessment(
    dc_host: Optional[str] = None,
    domain: Optional[str] = None,
    assessment_mode: str = "unauth",
    offline_bundle_path: Optional[Path] = None,
    timeout: float = 2.5,
) -> Tuple[Dict[str, Any], List[Finding]]:
    """
    TIRad Controller: orchestrates LDAP, Kerberos, AD Posture, and AD ACL assessments
    across live DCs (unauth/auth) or offline sanitized AD JSON bundles.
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

    all_findings: List[Finding] = []
    ldap_records: List[Dict[str, Any]] = list(ad_data.get("ldap") or [])

    # 1. LDAP / LDAPS checks (works in unauth live mode AND offline bundle mode)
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

    # 2. Kerberos, AD Posture & AD ACL checks (offline bundle or authenticated mode)
    acl_graph: Dict[str, Any] = {}
    if offline_bundle_path or assessment_mode in ("auth", "active-validate"):
        try:
            all_findings.extend(audit_kerberos_posture(ad_data))
        except Exception as exc:
            all_findings.append(Finding(
                check_id="TIRAD-ERR-KRB",
                title="TIRad Kerberos Module Error",
                category="TIRad Kerberos Security",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_asset=str(ad_data.get("domain")),
                summary=f"Kerberos step failed safely: {type(exc).__name__}: {exc}",
                evidence={"error": str(exc)},
            ))
        try:
            all_findings.extend(audit_ad_posture(ad_data))
        except Exception as exc:
            all_findings.append(Finding(
                check_id="TIRAD-ERR-POSTURE",
                title="TIRad AD Posture Module Error",
                category="TIRad Directory Posture",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_asset=str(ad_data.get("domain")),
                summary=f"AD posture step failed safely: {type(exc).__name__}: {exc}",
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
