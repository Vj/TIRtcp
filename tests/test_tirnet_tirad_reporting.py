from __future__ import annotations

import csv
import json
from pathlib import Path

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.modules.tirnet.compliance_and_scoring import (
    compare_auth_vs_unauth,
    compute_infrastructure_score,
    enrich_findings_with_compliance,
)
from analyzer.modules.tirnet.integrated_runner import run_integrated_tirnet_tirad
from analyzer.reporting.tirnet_tirad_report import render_attack_path_svg


def test_compliance_enrichment_and_score_calculation() -> None:
    findings = [
        Finding(
            check_id="TIRNET-SMB-001",
            title="SMB Signing Not Required",
            category="TIRnet SMB Security",
            status=FindingStatus.FAIL,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            affected_asset="fs01.corp.local",
            summary="SMB signing disabled",
            evidence={},
        ),
        Finding(
            check_id="TIRAD-LDAP-003",
            title="LDAP Channel Binding Not Enforced",
            category="TIRad LDAP Security",
            status=FindingStatus.FAIL,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            affected_asset="dc01.corp.local",
            summary="CBT disabled",
            evidence={},
        ),
    ]
    enrich_findings_with_compliance(findings)
    assert "iso_27001_2022" in findings[0].evidence["compliance_frameworks"]
    # Prefix-family fallback for TIRAD-LDAP-003 -> TIRAD-LDAP-001
    assert "cis_win_server" in findings[1].evidence["compliance_frameworks"]

    score = compute_infrastructure_score(findings)
    assert score["score"] == 80
    assert score["rating"] == "Moderate"
    assert score["fail_by_severity"]["high"] == 2


def test_attack_path_svg_xss_safe_rendering() -> None:
    svg = render_attack_path_svg({
        "edges": [
            {"source": "IT_Ops<script>", "relation": "WriteDACL", "target": "CN=Domain Admins,DC=corp,DC=local"},
        ]
    })
    assert svg.startswith("<svg")
    assert "WriteDACL" in svg
    assert "<script>" not in svg
    assert "&lt;script&gt;" in svg


def test_integrated_runner_cross_correlates_reports_and_auth_diff(tmp_path: Path) -> None:
    net_snap = tmp_path / "net.json"
    net_snap.write_text(json.dumps({
        "assets": [{"ip": "10.10.0.10", "hostname": "dc01.corp.local", "open_ports": [53, 88, 389, 445, 636]}],
        "smb": [{"host": "10.10.0.10", "hostname": "dc01.corp.local", "reachable": True, "signing_required": True, "smbv1_supported": False}],
    }), encoding="utf-8")

    ad_snap = tmp_path / "ad.json"
    ad_snap.write_text(json.dumps({
        "domain": "corp.local",
        "ldap": [{"hostname": "dc01.corp.local", "ldap_389_open": True, "ldaps_636_open": True, "ldap_signing_required": False, "channel_binding_enforced": False}],
        "users": [{"sam_account_name": "svc_app", "enabled": True, "service_principal_names": ["HTTP/app01"], "admin_count": 1}],
        "acls": [{"principal": "Helpdesk", "target_object": "CN=Domain Admins,DC=corp,DC=local", "right": "GenericAll", "access_type": "Allow"}],
    }), encoding="utf-8")

    # Simulate prior unauthenticated JSON with only discovery finding
    unauth_json = tmp_path / "unauth.json"
    unauth_json.write_text(json.dumps({"findings": [{"check_id": "TIRNET-DISC-001", "affected_asset": "internal-network"}]}), encoding="utf-8")

    artifacts, findings = run_integrated_tirnet_tirad(
        engagement_id="ENG-QA-001",
        out_dir=tmp_path / "out",
        assessment_mode="auth",
        tirnet_snapshot_json=net_snap,
        tirad_offline_bundle=ad_snap,
        compare_unauth_json=unauth_json,
    )

    ids = {f.check_id for f in findings}
    # Verify cross-correlation: SMB signing was True, yet TIRad LDAP signing=False triggered TIRNET-NTLM-002 CRITICAL!
    assert "TIRNET-NTLM-002" in ids
    assert Path(artifacts["executive_html"]).exists()
    assert Path(artifacts["technical_html"]).exists()
    assert Path(artifacts["json_report"]).exists()
    assert Path(artifacts["csv_report"]).exists()

    exec_txt = Path(artifacts["executive_html"]).read_text(encoding="utf-8")
    tech_txt = Path(artifacts["technical_html"]).read_text(encoding="utf-8")
    assert "ENG-QA-001" in exec_txt
    assert "Authenticated vs. Unauthenticated Visibility Comparison" in exec_txt
    assert "<svg" in tech_txt

    with Path(artifacts["csv_report"]).open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == len(findings)
    assert "expected_result" in rows[0] and "proof_of_concept" in rows[0]
