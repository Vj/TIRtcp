from __future__ import annotations

import json
from pathlib import Path

from analyzer.core.policy_gate import evaluate_policy_gate
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.core.workspace_seal import seal_output_directory, verify_sealed_directory
from analyzer.modules.tirad.attack_path_engine import analyze_attack_paths, render_chokepoint_svg
from analyzer.modules.tirnet.compliance_and_scoring import compute_infrastructure_score
from analyzer.modules.tirnet.integrated_runner import run_integrated_tirnet_tirad


def test_multihop_attack_path_chokepoint_and_xss_safe_svg() -> None:
    acl_graph = {
        "edges": [
            {"source": "jdoe<script>", "relation": "MemberOf", "target": "Helpdesk_Tier1"},
            {"source": "Helpdesk_Tier1", "relation": "MemberOf", "target": "IT_Ops"},
            {"source": "IT_Ops", "relation": "WriteDACL", "target": "CN=Domain Admins,DC=corp,DC=local"},
            {"source": "svc_deploy", "relation": "MemberOf", "target": "IT_Ops"},
        ]
    }
    findings = [
        Finding(
            check_id="TIRAD-ADCS-001",
            title="ADCS ESC1",
            category="TIRad ADCS",
            status=FindingStatus.FAIL,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            affected_asset="corp.local",
            summary="ESC1 exposed",
            evidence={"esc1_templates": [{"template": "UserWebESC1", "low_priv_enrollees": ["Domain Users"]}]},
        )
    ]

    res = analyze_attack_paths(acl_graph, findings)
    assert res["tier0_path_count"] >= 4
    assert res["blast_radius"]["shortest_hop_count"] == 1
    # IT_Ops -> WriteDACL -> Domain Admins is shared across IT_Ops, Helpdesk_Tier1, jdoe, and svc_deploy
    top_choke = res["chokepoints"][0]
    assert top_choke["source"] == "IT_Ops"
    assert top_choke["paths_broken_if_remediated"] >= 3

    svg = render_chokepoint_svg(res)
    assert svg.startswith("<svg")
    assert "<script>" not in svg


def test_policy_as_code_gate_pass_and_fail() -> None:
    pass_findings = [
        Finding(
            check_id="TIRNET-SMB-001",
            title="SMB Signing Enforced",
            category="SMB",
            status=FindingStatus.VERIFIED_PASS,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_asset="fs01",
            summary="Enforced",
            evidence={},
        )
    ]
    res_pass = evaluate_policy_gate("strict_production", compute_infrastructure_score(pass_findings), pass_findings, tier0_path_count=0)
    assert res_pass["passed"] is True and res_pass["exit_code"] == 0

    fail_findings = [
        Finding(
            check_id="TIRAD-ADCS-001",
            title="ADCS ESC1",
            category="ADCS",
            status=FindingStatus.FAIL,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            affected_asset="corp.local",
            summary="ESC1",
            evidence={},
        )
    ]
    res_fail = evaluate_policy_gate("strict_production", compute_infrastructure_score(fail_findings), fail_findings, tier0_path_count=1)
    assert res_fail["passed"] is False and res_fail["exit_code"] == 2
    assert any("TIRAD-ADCS-001" in v for v in res_fail["violations"])


def test_cryptographic_workspace_sealing_and_tamper_detection(tmp_path: Path) -> None:
    eng_dir = tmp_path / "eng_out"
    eng_dir.mkdir()
    (eng_dir / "report.json").write_text('{"score": 90}', encoding="utf-8")
    (eng_dir / "exec.html").write_text("<html><body>OK</body></html>", encoding="utf-8")

    key = "staarken-seal-key-2026"
    seal_p = seal_output_directory(eng_dir, engagement_id="ENG-SEAL-01", hmac_key=key)
    assert seal_p.exists()

    ok, detail = verify_sealed_directory(eng_dir, hmac_key=key)
    assert ok is True and detail["checked_files"] == 2

    # Wrong HMAC key must fail
    ok_bad_key, detail_bad_key = verify_sealed_directory(eng_dir, hmac_key="wrong-key")
    assert ok_bad_key is False and detail_bad_key["hmac_ok"] is False

    # Tampering with an artifact must be detected
    (eng_dir / "report.json").write_text('{"score": 100}', encoding="utf-8")
    ok_tampered, detail_tampered = verify_sealed_directory(eng_dir, hmac_key=key)
    assert ok_tampered is False and "report.json" in detail_tampered["modified_files"]


def test_integrated_runner_generates_attack_paths_policy_gate_and_seal(tmp_path: Path) -> None:
    ad_file = tmp_path / "ad.json"
    ad_file.write_text(json.dumps({
        "domain": "corp.local",
        "group_memberships": {"Helpdesk": ["alice"]},
        "acls": [{"principal": "Helpdesk", "target_object": "CN=Domain Admins,DC=corp,DC=local", "right": "WriteDACL", "access_type": "Allow"}],
    }), encoding="utf-8")

    artifacts, _ = run_integrated_tirnet_tirad(
        engagement_id="ENG-V410-E2E",
        out_dir=tmp_path / "out",
        assessment_mode="auth",
        tirad_offline_bundle=ad_file,
        policy_gate_name="strict_production",
        seal_evidence=True,
        seal_hmac_key="e2e-seal-secret",
    )

    assert Path(artifacts["attack_paths_json"]).exists()
    assert artifacts["tier0_attack_path_count"] >= 2
    assert Path(artifacts["policy_gate_json"]).exists()
    assert artifacts["policy_gate"]["passed"] is False
    assert Path(artifacts["seal_manifest"]).exists()

    ok, _ = verify_sealed_directory(Path(artifacts["seal_manifest"]).parent, hmac_key="e2e-seal-secret")
    assert ok is True
