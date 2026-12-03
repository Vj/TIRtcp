from __future__ import annotations

import json
import sqlite3
import threading
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from analyzer.core.evidence_intelligence import EvidenceRepository
from analyzer.core.false_positive_manager import apply_false_positive_governance, detect_and_mark_duplicates
from analyzer.core.finding_validator import validate_findings
from analyzer.core.remediation_verifier import verify_remediation
from analyzer.core.risk_scoring import score_findings_advanced
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.core.tir_database import init_and_migrate_db
from analyzer.core.workspace_seal import verify_sealed_directory
from analyzer.integrations.tir_web_ui import create_workbench_server
from analyzer.modules.tirnet.integrated_runner import run_integrated_tirnet_tirad


def test_m21_finding_validation_engine_classifications_conflicts_and_staleness() -> None:
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
    stale_ts = (now - timedelta(days=45)).isoformat()
    fresh_ts = (now - timedelta(days=1)).isoformat()

    findings = [
        # 1. Two independent methods + fresh -> confirmed
        Finding(
            check_id="TIRNET-SMB-001",
            title="SMB Signing Not Required",
            category="TIRnet SMB",
            status=FindingStatus.FAIL,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            affected_asset="10.10.0.20",
            summary="SMB signing disabled",
            evidence={
                "detection_methods": ["smb2_negotiate_probe", "ntlm_relay_correlator"],
                "collected_utc": fresh_ts,
            },
        ),
        # 2. Single heuristic method -> probable
        Finding(
            check_id="TIRNET-SVC-002",
            title="Probable Legacy Service Banner",
            category="TIRnet Service",
            status=FindingStatus.FAIL,
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            affected_asset="10.10.0.21",
            summary="Banner suggests legacy service",
            evidence={"detection_method": "tcp_banner_grab", "collected_utc": fresh_ts},
        ),
        # 3. Low confidence -> potential
        Finding(
            check_id="TIRNET-DNS-009",
            title="Potential DNS Recursion",
            category="TIRnet DNS",
            status=FindingStatus.OBSERVATION,
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            affected_asset="10.10.0.22",
            summary="Unverified indicator",
            evidence={"collected_utc": fresh_ts},
        ),
        # 4 & 5. Cross-source conflict (Fail vs Verified Pass on same check_id + asset) -> potential
        Finding(
            check_id="TIRAD-LDAP-001",
            title="LDAP Signing Not Enforced",
            category="TIRad LDAP",
            status=FindingStatus.FAIL,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            affected_asset="dc01.corp.local",
            summary="LDAP unsigned bind allowed",
            evidence={"detection_method": "ldap_probe", "collected_utc": fresh_ts},
        ),
        Finding(
            check_id="TIRAD-LDAP-001",
            title="LDAP Signing Enforced",
            category="TIRad LDAP",
            status=FindingStatus.VERIFIED_PASS,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_asset="dc01.corp.local",
            summary="LDAP signing enforced per GPO",
            evidence={"detection_method": "gpo_parser", "collected_utc": fresh_ts},
        ),
        # 6. Stale evidence (> 30 days) -> downgraded from confirmed to probable
        Finding(
            check_id="TIRNET-TLS-001",
            title="Weak TLS 1.0 Enabled",
            category="TIRnet TLS",
            status=FindingStatus.FAIL,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            affected_asset="10.10.0.30",
            summary="TLS 1.0 negotiated",
            evidence={"detection_methods": ["tls_handshake", "ssl_scan"], "collected_utc": stale_ts},
        ),
    ]

    prior_hist = {"TIRNET-SMB-001::10.10.0.20": [{"validated_utc": stale_ts, "classification": "probable"}]}
    validated, summary = validate_findings(findings, max_evidence_age_days=30, prior_history=prior_hist, now_utc=now)

    assert summary["confirmed_count"] == 1
    assert summary["probable_count"] == 2  # SVC-002 + stale TLS-001
    assert summary["potential_count"] == 3  # DNS-009 + 2 conflicted LDAP-001 entries
    assert summary["conflicted_count"] == 2
    assert summary["stale_count"] == 1

    assert validated[0].evidence["validation"]["classification"] == "confirmed"
    assert len(validated[0].evidence["validation"]["validation_history"]) == 2
    assert validated[3].evidence["validation"]["conflict_detected"] is True
    assert validated[5].evidence["validation"]["is_stale"] is True


def test_m22_evidence_intelligence_repository_export_and_tamper_detection(tmp_path: Path) -> None:
    snap = tmp_path / "net_snap.json"
    snap.write_text(json.dumps({"assets": [{"ip": "10.10.0.5"}]}), encoding="utf-8")

    f1 = Finding(
        check_id="TIRNET-SMB-001",
        title="SMB Signing Disabled",
        category="TIRnet SMB",
        status=FindingStatus.FAIL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        affected_asset="10.10.0.5",
        summary="Signing not required",
        evidence={"signing_required": False, "detection_method": "smb2_probe"},
    )

    repo = EvidenceRepository(tmp_path / "ev_repo")
    stats = repo.ingest_findings_evidence(
        [f1],
        engagement_id="ENG-M22",
        assessment_mode="unauth",
        source_artifacts=[("TIRNET", snap)],
        operator="assessor1",
    )
    assert stats["total_evidence_items"] == 2
    assert stats["findings_mapped"] == 1
    assert len(f1.evidence["evidence_refs"]) == 2

    bundle_info = repo.export_evidence_bundle(
        out_json=tmp_path / "evidence_bundle.json",
        zip_path=tmp_path / "evidence_bundle.zip",
        engagement_id="ENG-M22",
    )
    assert bundle_info["integrity_ok"] is True
    assert Path(bundle_info["bundle_zip"]).exists()
    with zipfile.ZipFile(bundle_info["bundle_zip"], "r") as zf:
        assert "EVIDENCE_MANIFEST.json" in zf.namelist()

    # Negative test: tamper with stored evidence object
    first_meta = next(iter(repo.index["evidence_items"].values()))
    obj_path = repo.repo_dir / first_meta["storage_relpath"]
    obj_path.write_bytes(b'{"tampered": true}')
    ok, integrity = repo.verify_repository_integrity()
    assert ok is False
    assert first_meta["evidence_id"] in integrity["tampered_items"]


def test_m23_false_positive_duplicates_governance_expiry_and_reopen() -> None:
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
    f_exact_1 = Finding(
        check_id="TIRNET-SMB-001",
        title="SMB Signing Disabled",
        category="SMB",
        status=FindingStatus.FAIL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        affected_asset="srv01",
        summary="Missing signing",
        evidence={},
    )
    f_exact_2 = Finding(
        check_id="TIRNET-SMB-001",
        title="SMB Signing Disabled",
        category="SMB",
        status=FindingStatus.FAIL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        affected_asset="srv01",
        summary="Missing signing duplicate",
        evidence={},
    )
    f_sem = Finding(
        check_id="TIRNET-SMB-999",
        title="smb  signing   disabled",
        category="SMB",
        status=FindingStatus.FAIL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        affected_asset="srv01",
        summary="Semantic duplicate",
        evidence={},
    )
    f_exp = Finding(
        check_id="TIRNET-TLS-001",
        title="TLS 1.0 Enabled",
        category="TLS",
        status=FindingStatus.FAIL,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        affected_asset="srv02",
        summary="Legacy TLS",
        evidence={},
    )
    f_invalid = Finding(
        check_id="TIRAD-KRB-001",
        title="Kerberoastable SPN",
        category="Kerberos",
        status=FindingStatus.FAIL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        affected_asset="svc_sql",
        summary="SPN exposed",
        evidence={},
    )
    f_reopen = Finding(
        check_id="TIRAD-LDAP-001",
        title="LDAP Signing Disabled",
        category="LDAP",
        status=FindingStatus.FAIL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        affected_asset="dc01",
        summary="Unsigned LDAP returned",
        evidence={},
    )

    deduped, dup_stats = detect_and_mark_duplicates([f_exact_1, f_exact_2, f_sem, f_exp, f_invalid, f_reopen], deduplicate=True)
    assert dup_stats["exact_duplicates_detected"] == 1
    assert dup_stats["semantic_duplicates_detected"] == 1
    assert len(deduped) == 4

    decisions = [
        # Valid active suppression with assessor + justification + future expiry
        {
            "check_id": "TIRNET-SMB-001",
            "affected_asset": "srv01",
            "decision": "false_positive",
            "assessor": "alice.sec",
            "justification": "Verified isolated host with IPsec transport encryption.",
            "expires_utc": (now + timedelta(days=60)).isoformat(),
        },
        # Expired suppression -> must stay FAIL and mark reopened
        {
            "check_id": "TIRNET-TLS-001",
            "affected_asset": "srv02",
            "decision": "accepted_risk",
            "assessor": "alice.sec",
            "justification": "Temporary exception during TLS 1.2 upgrade.",
            "expires_utc": (now - timedelta(days=2)).isoformat(),
        },
        # Missing assessor -> rejected under strict governance
        {
            "check_id": "TIRAD-KRB-001",
            "affected_asset": "svc_sql",
            "decision": "false_positive",
            "justification": "No assessor provided",
        },
    ]
    prior_lifecycle = {"TIRAD-LDAP-001::dc01": {"state": "VERIFIED_CLOSED"}}

    governed, fp_stats = apply_false_positive_governance(
        deduped,
        triage_decisions=decisions,
        prior_lifecycle=prior_lifecycle,
        now_utc=now,
        require_assessor=True,
    )

    assert fp_stats["suppressed_false_positive"] == 1
    assert fp_stats["expired_suppressions"] == 1
    assert fp_stats["rejected_invalid_suppression"] == 1
    assert fp_stats["reopened_count"] == 2  # expired TLS-001 + prior closed LDAP-001
    assert governed[0].status == FindingStatus.OBSERVATION  # SMB-001 suppressed
    assert governed[1].status == FindingStatus.FAIL         # TLS-001 expired
    assert governed[2].status == FindingStatus.FAIL         # KRB-001 rejected
    assert governed[3].evidence["lifecycle"]["state"] == "REOPENED"


def test_m24_advanced_risk_scoring_all_seven_factors() -> None:
    f_high_ctx = Finding(
        check_id="TIRAD-ADCS-001",
        title="ADCS ESC1",
        category="TIRad ADCS",
        status=FindingStatus.FAIL,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        affected_asset="dc01.corp.local",
        summary="ESC1 exposed",
        evidence={
            "cvss": 8.8,
            "network_exposure": "routable_internal",
            "in_cisa_kev": True,
            "business_impact": "tier0_identity",
            "validation": {"classification": "confirmed"},
            "compensating_controls": ["mfa_enforced"],
        },
    )
    f_low_ctx = Finding(
        check_id="TIRNET-INFO-001",
        title="Weak Banner",
        category="TIRnet",
        status=FindingStatus.FAIL,
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        affected_asset="ws01",
        summary="Banner",
        evidence={
            "cvss": 4.0,
            "asset_criticality": "low",
            "network_exposure": "segmented",
            "business_impact": "workstation",
            "validation": {"classification": "potential"},
        },
    )
    f_pass = Finding(
        check_id="TIRNET-SMB-002",
        title="SMB Pass",
        category="SMB",
        status=FindingStatus.VERIFIED_PASS,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        affected_asset="dc01.corp.local",
        summary="Pass",
        evidence={},
    )

    scored, summary = score_findings_advanced(
        [f_high_ctx, f_low_ctx, f_pass],
        assets=[{"hostname": "dc01.corp.local", "role": "Domain Controller", "criticality": "critical"}],
        attack_paths={"tier0_path_count": 3},
        global_compensating_controls=["network_segmentation"],
    )

    r_high = scored[0].evidence["advanced_risk"]
    r_low = scored[1].evidence["advanced_risk"]
    r_pass = scored[2].evidence["advanced_risk"]

    assert r_high["score_10"] > r_low["score_10"]
    assert r_pass["score_10"] == 0.0
    assert "mfa_enforced" in r_high["factors"]["compensating_controls"]
    assert "network_segmentation" in r_high["factors"]["compensating_controls"]
    assert r_high["factors"]["compensating_reduction"] > 0
    assert summary["active_fail_count"] == 2
    assert summary["top_prioritized_risks"][0]["check_id"] == "TIRAD-ADCS-001"


def test_m25_remediation_verification_closure_and_residual_risk() -> None:
    prior_findings = [
        {"check_id": "TIRNET-SMB-001", "affected_asset": "fs01", "status": "Fail", "severity": "High", "evidence": {"advanced_risk": {"score_10": 8.0}}},
        {"check_id": "TIRNET-TLS-001", "affected_asset": "app01", "status": "Fail", "severity": "Medium", "evidence": {"advanced_risk": {"score_10": 6.0}}},
        {"check_id": "TIRAD-LDAP-001", "affected_asset": "dc01", "status": "Fail", "severity": "High", "evidence": {"advanced_risk": {"score_10": 8.5}}},
    ]
    current = [
        Finding(
            check_id="TIRNET-SMB-001",
            title="SMB Signing Enforced",
            category="SMB",
            status=FindingStatus.VERIFIED_PASS,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_asset="fs01",
            summary="Signing required",
            evidence={"validation": {"conflict_detected": False, "is_stale": False}},
        ),
        # TIRNET-TLS-001 omitted -> must be UNVERIFIED_ABSENCE, not VERIFIED_CLOSED
        Finding(
            check_id="TIRAD-LDAP-001",
            title="LDAP Signing Still Missing",
            category="LDAP",
            status=FindingStatus.FAIL,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            affected_asset="dc01",
            summary="Still missing",
            evidence={"advanced_risk": {"score_10": 8.5}},
        ),
    ]

    rem = verify_remediation(current_findings=current, previous_findings=prior_findings)
    assert rem is not None
    assert rem["verified_closed_count"] == 1
    assert rem["unverified_absence_count"] == 1
    assert rem["still_open_count"] == 1
    assert rem["residual_risk"]["baseline_risk_points"] == 22.5
    assert rem["residual_risk"]["residual_risk_points"] == 11.5  # 8.5 still open + 3.0 (50% of unverified 6.0)
    assert rem["residual_risk"]["risk_reduction_pct"] > 40.0


def test_v420_integrated_runner_db_v3_webui_and_seal(tmp_path: Path) -> None:
    ad_file = tmp_path / "ad.json"
    ad_file.write_text(json.dumps({
        "domain": "corp.local",
        "ldap": [{"hostname": "dc01.corp.local", "ldap_389_open": True, "ldaps_636_open": True, "ldap_signing_required": False}],
        "group_memberships": {"Helpdesk": ["alice"]},
        "acls": [{"principal": "Helpdesk", "target_object": "CN=Domain Admins,DC=corp,DC=local", "right": "WriteDACL", "access_type": "Allow"}],
    }), encoding="utf-8")

    db_path = tmp_path / "shared_v420.db"
    assert init_and_migrate_db(db_path) >= 3

    # Run 1 (Baseline)
    art1, _ = run_integrated_tirnet_tirad(
        engagement_id="ENG-V420-RUN1",
        out_dir=tmp_path / "run1",
        assessment_mode="auth",
        tirad_offline_bundle=ad_file,
        history_db_path=db_path,
        export_evidence_zip=True,
        seal_evidence=True,
        seal_hmac_key="v420-seal-secret",
    )

    assert Path(art1["validation_summary_json"]).exists()
    assert Path(art1["evidence_bundle_json"]).exists()
    assert Path(art1["evidence_bundle_zip"]).exists()
    assert Path(art1["false_positive_governance_json"]).exists()
    assert Path(art1["advanced_risk_summary_json"]).exists()
    ok_seal, _ = verify_sealed_directory(Path(art1["seal_manifest"]).parent, hmac_key="v420-seal-secret")
    assert ok_seal is True

    with sqlite3.connect(str(db_path)) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {
        "finding_validation_history",
        "evidence_repository",
        "finding_evidence_map",
        "finding_suppressions",
        "finding_lifecycle",
        "remediation_tracking",
    }.issubset(tables)

    # Run 2 (Remediation reassessment: LDAP signing fixed!)
    ad_file_fixed = tmp_path / "ad_fixed.json"
    ad_file_fixed.write_text(json.dumps({
        "domain": "corp.local",
        "ldap": [{"hostname": "dc01.corp.local", "ldap_389_open": True, "ldaps_636_open": True, "ldap_signing_required": True, "channel_binding": True}],
        "group_memberships": {"Helpdesk": ["alice"]},
        "acls": [{"principal": "Helpdesk", "target_object": "CN=Domain Admins,DC=corp,DC=local", "right": "WriteDACL", "access_type": "Allow"}],
    }), encoding="utf-8")

    art2, _ = run_integrated_tirnet_tirad(
        engagement_id="ENG-V420-RUN2",
        out_dir=tmp_path / "run2",
        assessment_mode="auth",
        tirad_offline_bundle=ad_file_fixed,
        history_db_path=db_path,
        previous_report_json=Path(art1["json_report"]),
    )
    assert art2["remediation_verification"] is not None
    assert Path(art2["remediation_verification_json"]).exists()

    # Check Web UI v4.2.0 endpoints with Bearer token enforcement
    srv = create_workbench_server(db_path, host="127.0.0.1", port=0, api_token="v420-token")
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # Unauthenticated must return 401
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/runs/1/validation", timeout=3)
            assert False, "Expected 401 Unauthorized"
        except urllib.error.HTTPError as err:
            assert err.code == 401

        for endpoint in (
            "/api/runs/1/validation",
            "/api/runs/1/evidence",
            "/api/runs/2/remediation",
            "/api/lifecycle",
        ):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}{endpoint}",
                headers={"Authorization": "Bearer v420-token"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                assert resp.status == 200
                data = json.loads(resp.read().decode("utf-8"))
                assert isinstance(data, dict)
    finally:
        srv.shutdown()
        srv.server_close()

    # Run 3 (Regression: LDAP signing disabled again -> M23 automatically marks REOPENED from SQLite lifecycle)
    art3, f3 = run_integrated_tirnet_tirad(
        engagement_id="ENG-V420-RUN3",
        out_dir=tmp_path / "run3",
        assessment_mode="auth",
        tirad_offline_bundle=ad_file,
        history_db_path=db_path,
    )
    reopened_ldap = [f for f in f3 if f.check_id == "TIRAD-LDAP-002" and str(f.status.value) == "Fail"]
    assert reopened_ldap, "Expected TIRAD-LDAP-002 Fail in Run 3"
    assert (reopened_ldap[0].evidence.get("lifecycle") or {}).get("state") == "REOPENED"
    assert art3["triage_stats"]["reopened_count"] >= 1


def test_v420_cli_offline_assessment_and_verify_seal(tmp_path: Path) -> None:
    import subprocess
    import sys

    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("corp.local\n", encoding="utf-8")

    snap_file = tmp_path / "tirnet_snap.json"
    snap_file.write_text(json.dumps({
        "assets": [{"ip": "10.10.0.10", "hostname": "dc01.corp.local", "role": "Domain Controller", "criticality": "critical", "open_ports": [445, 389]}],
        "smb": [{"host": "10.10.0.10", "port": 445, "reachable": True, "smbv1_supported": False, "signing_enabled": True, "signing_required": False}],
    }), encoding="utf-8")

    out_dir = tmp_path / "cli_out"
    cmd = [
        sys.executable, "-m", "analyzer.tirtcp",
        "--target", str(scope_file),
        "--tirnet-snapshot-json", str(snap_file),
        "--engagement-id", "ENG-CLI-V420",
        "--output", str(out_dir),
        "--evidence-max-age-days", "15",
        "--export-evidence-zip",
        "--compensating-controls", "network_segmentation",
        "--seal-evidence",
        "--seal-key", "cli-seal-key",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr

    tir_out = out_dir / "tirnet_tirad"
    assert (tir_out / "validation_summary.json").exists()
    assert (tir_out / "evidence_intelligence_bundle.zip").exists()
    assert (tir_out / "SEAL_MANIFEST.json").exists()

    verify_ok = subprocess.run(
        [sys.executable, "-m", "analyzer.tirtcp", "--verify-seal", str(tir_out), "--seal-key", "cli-seal-key"],
        capture_output=True, text=True, timeout=30,
    )
    assert verify_ok.returncode == 0, verify_ok.stdout + verify_ok.stderr

    # Tamper and verify CLI --verify-seal fails with exit code 2
    (tir_out / "tirnet_tirad_report.json").write_text('{"tampered": true}', encoding="utf-8")
    verify_bad = subprocess.run(
        [sys.executable, "-m", "analyzer.tirtcp", "--verify-seal", str(tir_out), "--seal-key", "cli-seal-key"],
        capture_output=True, text=True, timeout=30,
    )
    assert verify_bad.returncode == 2
