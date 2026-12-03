from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.core.tir_database import (
    compare_latest_runs,
    export_trend_dashboard_html,
    get_historical_trend,
    init_and_migrate_db,
    record_assessment_run,
)
from analyzer.modules.tirnet.compliance_and_scoring import compute_infrastructure_score
from analyzer.modules.tirnet.integrated_runner import run_integrated_tirnet_tirad


def test_sqlite_migrations_multi_run_deltas_and_svg_dashboard(tmp_path: Path) -> None:
    db = tmp_path / "history.db"
    v1 = init_and_migrate_db(db)
    v2 = init_and_migrate_db(db)
    assert v1 >= 2 and v2 == v1

    with sqlite3.connect(str(db)) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {"schema_migrations", "engagements", "assets", "findings", "compliance_summary", "audit_events"}.issubset(tables)

    f_smb = Finding(
        check_id="TIRNET-SMB-001",
        title="SMB Signing Not Required",
        category="TIRnet SMB",
        status=FindingStatus.FAIL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        affected_asset="fs01.corp.local",
        summary="SMB signing disabled",
        evidence={"compliance_frameworks": {"iso_27001_2022": ["A.8.20"]}},
    )
    f_adcs = Finding(
        check_id="TIRAD-ADCS-001",
        title="ADCS ESC1 Template",
        category="TIRad ADCS",
        status=FindingStatus.FAIL,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        affected_asset="corp.local",
        summary="ESC1 exposed",
        evidence={"compliance_frameworks": {"iso_27001_2022": ["A.8.24"]}},
    )

    # Run 1: 2 failures (Critical + High -> score 72)
    r1 = record_assessment_run(
        db,
        engagement_id="ENG-Q1<test>",
        scope="10.10.0.0/24",
        assessment_mode="auth",
        score_info=compute_infrastructure_score([f_smb, f_adcs]),
        assets=[{"ip": "10.10.0.20", "hostname": "fs01.corp.local", "open_ports": [445], "reachable": True}],
        findings=[f_smb, f_adcs],
    )

    # Run 2: ADCS fixed, only SMB remains (score 90)
    r2 = record_assessment_run(
        db,
        engagement_id="ENG-Q2",
        scope="10.10.0.0/24",
        assessment_mode="auth",
        score_info=compute_infrastructure_score([f_smb]),
        assets=[{"ip": "10.10.0.20", "hostname": "fs01.corp.local", "open_ports": [445], "reachable": True}],
        findings=[f_smb],
    )

    trend = get_historical_trend(db)
    assert len(trend) == 2
    assert trend[0]["score"] == 72 and trend[1]["score"] == 90

    delta = compare_latest_runs(db, r2, r1)
    assert delta is not None
    assert delta["score_delta"] == 18
    assert delta["resolved_count"] == 1
    assert delta["persistent_count"] == 1
    assert delta["new_count"] == 0

    dash_p = export_trend_dashboard_html(db, tmp_path / "trend.html")
    dash_html = dash_p.read_text(encoding="utf-8")
    assert "<svg" in dash_html
    assert "ENG-Q1&lt;test&gt;" in dash_html
    assert "<test>" not in dash_html
    assert "+18" in dash_html


def test_integrated_runner_persists_to_sqlite_history(tmp_path: Path) -> None:
    ad_file = tmp_path / "ad.json"
    ad_file.write_text(json.dumps({
        "domain": "corp.local",
        "ldap": [{"hostname": "dc01.corp.local", "ldap_389_open": True, "ldaps_636_open": True, "ldap_signing_required": False}],
    }), encoding="utf-8")

    shared_db = tmp_path / "shared_history.db"
    a1, _ = run_integrated_tirnet_tirad(
        engagement_id="ENG-DB-01",
        out_dir=tmp_path / "run1",
        assessment_mode="auth",
        tirad_offline_bundle=ad_file,
        history_db_path=shared_db,
    )
    a2, _ = run_integrated_tirnet_tirad(
        engagement_id="ENG-DB-02",
        out_dir=tmp_path / "run2",
        assessment_mode="auth",
        tirad_offline_bundle=ad_file,
        history_db_path=shared_db,
    )

    assert a1["db_run_id"] == 1 and a2["db_run_id"] == 2
    assert Path(a2["trend_dashboard_html"]).exists()
    assert a2["db_run_delta"]["persistent_count"] >= 1
