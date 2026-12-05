from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from analyzer.core.distributed_coordinator import (
    list_distributed_tasks,
    merge_worker_results,
    plan_distributed_shards,
    register_worker,
)
from analyzer.core.enterprise_manager import (
    TokenPrincipal,
    assign_engagement_to_client,
    list_clients,
    query_central_assets,
    register_client,
    upsert_central_assets,
)
from analyzer.core.enterprise_workflow import (
    build_windows_schtasks_preview,
    create_schedule,
    get_due_schedules,
    transition_workflow,
)
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.core.tir_database import init_and_migrate_db
from analyzer.integrations.siem_exporter import export_leef_file, export_ocsf_file
from analyzer.integrations.ticketing_connector import build_ticket_payloads, export_tickets_json
from analyzer.integrations.tir_web_ui import create_workbench_server
from analyzer.modules.online_intel.threat_intel_feed import enrich_findings_with_threat_intel
from analyzer.modules.tirnet.integrated_runner import run_integrated_tirnet_tirad


def test_m34_m35_m36_multiclient_assets_and_rbac_v1_api(tmp_path: Path) -> None:
    db = tmp_path / "ent.db"
    assert init_and_migrate_db(db) >= 4

    register_client(db, "acme", "ACME Corp", industry="BFSI", tier="enterprise")
    register_client(db, "globex", "Globex Ltd", industry="Tech", tier="standard")
    assert len(list_clients(db)) == 2
    assert len(list_clients(db, allowed_client_ids=["acme"])) == 1

    # Record two tenant-isolated runs
    ad_a = tmp_path / "ad_a.json"
    ad_a.write_text(json.dumps({"domain": "acme.local", "ldap": [{"hostname": "dc-a", "ldap_signing_required": False}]}), encoding="utf-8")
    ad_b = tmp_path / "ad_b.json"
    ad_b.write_text(json.dumps({"domain": "globex.local", "ldap": [{"hostname": "dc-b", "ldap_signing_required": False}]}), encoding="utf-8")

    run_integrated_tirnet_tirad("ENG-ACME-1", tmp_path / "out_a", tirad_offline_bundle=ad_a, history_db_path=db, client_id="acme")
    run_integrated_tirnet_tirad("ENG-GLOBEX-1", tmp_path / "out_b", tirad_offline_bundle=ad_b, history_db_path=db, client_id="globex")
    upsert_central_assets(db, [{"ip": "10.1.0.10", "hostname": "dc-a.acme.local", "role": "Domain Controller", "open_ports": [389, 445]}], client_id="acme", run_id=1)
    upsert_central_assets(db, [{"ip": "10.2.0.10", "hostname": "dc-b.globex.local", "role": "Domain Controller", "open_ports": [389]}], client_id="globex", run_id=2)

    assert len(query_central_assets(db, client_id="acme")) == 1
    assert len(query_central_assets(db)) == 2

    principals = [
        TokenPrincipal(token="tok-acme-auditor", operator="bob.acme", role="auditor", client_ids=["acme"]),
        TokenPrincipal(token="tok-admin", operator="alice.admin", role="admin", client_ids=[]),
    ]
    srv = create_workbench_server(db, host="127.0.0.1", port=0, principals=principals)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # 1. Tenant-scoped auditor can read ACME runs via /api/v1/runs
        req_ok = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/runs", headers={"Authorization": "Bearer tok-acme-auditor"})
        with urllib.request.urlopen(req_ok, timeout=3) as resp:
            runs_data = json.loads(resp.read().decode("utf-8"))
        assert len(runs_data["runs"]) == 1
        assert runs_data["runs"][0]["engagement_id"] == "ENG-ACME-1"

        # 2. Tenant-scoped auditor CANNOT read Globex run #2 -> 403 Forbidden
        req_cross = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/runs/2/findings", headers={"Authorization": "Bearer tok-acme-auditor"})
        with pytest.raises(urllib.error.HTTPError) as exc_cross:
            urllib.request.urlopen(req_cross, timeout=3)
        assert exc_cross.value.code == 403

        # 3. Auditor CANNOT POST /api/v1/clients -> 403 Forbidden
        req_post = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/clients",
            data=json.dumps({"client_id": "initech", "name": "Initech"}).encode("utf-8"),
            headers={"Authorization": "Bearer tok-acme-auditor", "Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_post:
            urllib.request.urlopen(req_post, timeout=3)
        assert exc_post.value.code == 403

        # 4. Admin can export LEEF & OCSF via /api/v1/runs/1/export/leef & ocsf
        for fmt in ("leef", "ocsf"):
            r_exp = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/runs/1/export/{fmt}", headers={"Authorization": "Bearer tok-admin"})
            with urllib.request.urlopen(r_exp, timeout=3) as resp:
                assert resp.status == 200
    finally:
        srv.shutdown()
        srv.server_close()


def test_m37_m38_workflow_transitions_and_schedules(tmp_path: Path) -> None:
    db = tmp_path / "wf.db"
    init_and_migrate_db(db)

    wf = transition_workflow(db, "ENG-WF-1", "SCOPED", actor="assessor1", role="assessor", note="Scope confirmed")
    assert wf["state"] == "SCOPED"
    wf = transition_workflow(db, "ENG-WF-1", "IN_PROGRESS", actor="assessor1", role="assessor")
    wf = transition_workflow(db, "ENG-WF-1", "EVIDENCE_REVIEW", actor="assessor1", role="assessor")

    # Assessor cannot approve report (RBAC)
    with pytest.raises(PermissionError):
        transition_workflow(db, "ENG-WF-1", "APPROVED", actor="assessor1", role="assessor")

    # Reviewer can approve
    wf = transition_workflow(db, "ENG-WF-1", "APPROVED", actor="rev1", role="reviewer", note="Approved")
    assert wf["state"] == "APPROVED" and wf["reviewer"] == "rev1"

    # Invalid state transition must raise ValueError
    with pytest.raises(ValueError):
        transition_workflow(db, "ENG-WF-1", "SCOPED", actor="rev1", role="admin")

    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    sched = create_schedule(db, "SCH-01", "ENG-SCHED-1", ["10.10.0.0/24"], cadence="weekly", next_run_utc=past)
    due = get_due_schedules(db)
    assert len(due) == 1 and due[0]["schedule_id"] == "SCH-01"
    cmd = build_windows_schtasks_preview(sched)
    assert "schtasks /Create" in cmd and "--tirnet-subnet 10.10.0.0/24" in cmd


def test_m39_distributed_workers_sharding_and_integrity_merge(tmp_path: Path) -> None:
    db = tmp_path / "dist.db"
    register_worker(db, "worker-east", "scan-east.local", segment="10.10.0.0/16")
    register_worker(db, "worker-west", "scan-west.local", segment="10.20.0.0/16")
    tasks = plan_distributed_shards(db, "ENG-DIST-1", ["10.10.1.0/24", "10.20.1.0/24", "10.10.2.0/24"])
    assert len(tasks) == 2

    items_east = [{"check_id": "TIRNET-SMB-001", "title": "SMB Signing Disabled", "status": "Fail", "severity": "High", "affected_asset": "10.10.1.5", "summary": "Signing off"}]
    sha_east = hashlib.sha256(json.dumps(items_east, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()
    f_east = tmp_path / "east.json"
    f_east.write_text(json.dumps({"worker_id": "worker-east", "task_id": tasks[0]["task_id"], "findings": items_east, "findings_sha256": sha_east}), encoding="utf-8")

    merged, summary = merge_worker_results([f_east], db_path=db)
    assert summary["workers_aggregated"] == 1
    assert len(merged) == 1 and merged[0].evidence["distributed_worker"] == "worker-east"
    done_tasks = [t for t in list_distributed_tasks(db, "ENG-DIST-1") if t["state"] == "COMPLETED"]
    assert len(done_tasks) == 1

    # Tampered SHA-256 must fail closed
    f_bad = tmp_path / "bad.json"
    f_bad.write_text(json.dumps({"worker_id": "worker-bad", "findings": items_east, "findings_sha256": "0" * 64}), encoding="utf-8")
    with pytest.raises(ValueError, match="Integrity check failed"):
        merge_worker_results([f_bad], db_path=db)


def test_m40_threat_intel_and_m41_siem_ticketing_and_cli(tmp_path: Path) -> None:
    f1 = Finding(
        check_id="TIRNET-VULN-001",
        title="Netlogon Zerologon CVE-2020-1472",
        category="Patch",
        status=FindingStatus.FAIL,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        affected_asset="198.51.100.66",
        summary="Vulnerable DC communicating with suspicious indicator",
        evidence={"cve": "CVE-2020-1472"},
    )
    enriched, ti_sum = enrich_findings_with_threat_intel([f1])
    assert ti_sum["kev_matches"] >= 1 and ti_sum["ioc_matches"] >= 1
    assert enriched[0].evidence["in_cisa_kev"] is True

    leef_p = export_leef_file([f1], tmp_path / "out.leef", engagement_id="ENG-SIEM")
    ocsf_p = export_ocsf_file([f1], tmp_path / "out.ocsf.json", engagement_id="ENG-SIEM", client_id="acme")
    assert "LEEF:2.0|" in leef_p.read_text(encoding="utf-8")
    ocsf_obj = json.loads(ocsf_p.read_text(encoding="utf-8"))
    assert ocsf_obj["events"][0]["class_uid"] == 2004

    jira_p = export_tickets_json([f1], tmp_path / "jira.json", provider="jira", client_id="acme")
    assert json.loads(jira_p.read_text(encoding="utf-8"))["ticket_count"] == 1
    sn_tickets = build_ticket_payloads([f1], provider="servicenow", client_id="acme")
    assert sn_tickets[0]["urgency"] == "1"

    # CLI end-to-end with distributed worker bundle, client-id, threat-intel, and ticket export
    scope = tmp_path / "scope.txt"
    scope.write_text("acme.local\n", encoding="utf-8")
    worker_json = tmp_path / "worker1.json"
    worker_json.write_text(json.dumps({
        "worker_id": "w1",
        "findings": [{
            "check_id": "TIRNET-SMB-002",
            "title": "SMBv1 Enabled",
            "status": "Fail",
            "severity": "Critical",
            "affected_asset": "10.10.0.25",
            "summary": "SMBv1 negotiated password=supersecret",
            "evidence": {"cve": "CVE-2020-1472"},
        }],
    }), encoding="utf-8")

    cli_out = tmp_path / "cli_v440"
    res = subprocess.run(
        [
            sys.executable, "-m", "analyzer.tirtcp",
            "--target", str(scope),
            "--worker-result", str(worker_json),
            "--client-id", "acme",
            "--ticket-export", "jira",
            "--engagement-id", "ENG-V440-CLI",
            "--output", str(cli_out),
        ],
        capture_output=True, text=True, timeout=60,
    )
    assert res.returncode == 0, res.stderr
    tir_out = cli_out / "tirnet_tirad"
    assert (tir_out / "tirnet_tirad_findings.leef").exists()
    assert (tir_out / "tirnet_tirad_findings.ocsf.json").exists()
    assert (tir_out / "tickets_jira.json").exists()
    assert "supersecret" not in (tir_out / "tickets_jira.json").read_text(encoding="utf-8")
