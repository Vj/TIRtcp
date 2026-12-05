from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from analyzer import __version__
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.integrations.siem_exporter import (
    dispatch_webhook_alert,
    findings_to_cef_lines,
    findings_to_sarif_dict,
)
from analyzer.integrations.tir_web_ui import create_workbench_server
from analyzer.modules.tirnet.compliance_and_scoring import compute_infrastructure_score
from analyzer.modules.tirnet.integrated_runner import run_integrated_tirnet_tirad


def _sample_findings() -> list[Finding]:
    return [
        Finding(
            check_id="TIRAD-ADCS-001",
            title="ADCS ESC1 | SAN Supply",
            category="TIRad ADCS",
            status=FindingStatus.FAIL,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            affected_asset="corp.local",
            summary="ESC1 exposed with password=LeakShouldNotAppear99",
            evidence={"cwe": "CWE-295", "cvss": 9.3},
            remediation="Disable enrollee-supplied SAN.",
        ),
        Finding(
            check_id="TIRNET-SMB-001",
            title="SMB Signing Not Required",
            category="TIRnet SMB",
            status=FindingStatus.FAIL,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            affected_asset="fs01.corp.local",
            summary="Signing optional",
            evidence={"cwe": "CWE-345", "cvss": 5.3},
            remediation="Require SMB signing.",
        ),
    ]


def test_siem_cef_sarif_and_webhook_threshold_gating() -> None:
    findings = _sample_findings()

    # 1. CEF escaping + secret redaction
    cef = findings_to_cef_lines(findings, engagement_id="ENG-SIEM-1")
    assert len(cef) == 2
    assert cef[0].startswith(f"CEF:0|StaarkenInfoSec|TIRtcp-TIRnet|{__version__}|TIRAD-ADCS-001|ADCS ESC1 \\| SAN Supply|10|")
    assert "LeakShouldNotAppear99" not in cef[0]

    # 2. SARIF v2.1.0 structure
    sarif = findings_to_sarif_dict(findings, engagement_id="ENG-SIEM-1")
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["results"][0]["level"] == "error"
    assert "LeakShouldNotAppear99" not in json.dumps(sarif)

    # 3. Mock Webhook receiver verifying min_severity="high" drops MEDIUM finding
    received: list[dict] = []

    class _HookSrv(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            received.append(json.loads(self.rfile.read(ln).decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HookSrv)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ok, msg, payload = dispatch_webhook_alert(
            webhook_url=f"http://127.0.0.1:{port}/hook",
            engagement_id="ENG-SIEM-1",
            score_info=compute_infrastructure_score(findings),
            findings=findings,
            min_severity="high",
        )
        assert ok is True, msg
        assert payload["alert_count"] == 1
        assert received and received[0]["alerts"][0]["check_id"] == "TIRAD-ADCS-001"
        assert "LeakShouldNotAppear99" not in json.dumps(received[0])
    finally:
        srv.shutdown()


def test_local_web_workbench_api_auth_and_siem_downloads(tmp_path: Path) -> None:
    ad_file = tmp_path / "ad.json"
    ad_file.write_text(json.dumps({
        "domain": "corp.local",
        "adcs": {
            "certificate_templates": [{
                "name": "ESC1Demo",
                "certificate_name_flag": 1,
                "ekus": ["1.3.6.1.5.5.7.3.2"],
                "enrollment_principals": ["Domain Users"],
            }]
        },
    }), encoding="utf-8")

    db_file = tmp_path / "workbench.db"
    artifacts, _ = run_integrated_tirnet_tirad(
        engagement_id="ENG-WB-01",
        out_dir=tmp_path / "out",
        assessment_mode="auth",
        tirad_offline_bundle=ad_file,
        history_db_path=db_file,
    )
    assert Path(artifacts["cef_report"]).exists()
    assert Path(artifacts["sarif_report"]).exists()

    # Non-loopback bind must be refused
    with pytest.raises(ValueError, match="non-loopback"):
        create_workbench_server(db_file, host="0.0.0.0", port=0)

    # Loopback server with Bearer token protection
    token = "wb-secret-token-2026"
    srv = create_workbench_server(db_file, host="127.0.0.1", port=0, api_token=token)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # Unauthenticated /api/runs must fail 401
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/runs", timeout=3.0)
        assert exc_info.value.code == 401

        # Authenticated /api/runs, findings, and CEF/SARIF exports must succeed
        headers = {"Authorization": f"Bearer {token}"}
        req_runs = urllib.request.Request(f"http://127.0.0.1:{port}/api/runs", headers=headers)
        with urllib.request.urlopen(req_runs, timeout=3.0) as r:
            runs_data = json.loads(r.read().decode("utf-8"))
        assert len(runs_data["runs"]) == 1
        run_id = runs_data["runs"][0]["run_id"]

        req_cef = urllib.request.Request(f"http://127.0.0.1:{port}/api/runs/{run_id}/export/cef", headers=headers)
        with urllib.request.urlopen(req_cef, timeout=3.0) as r:
            cef_txt = r.read().decode("utf-8")
        assert f"CEF:0|StaarkenInfoSec|TIRtcp-TIRnet|{__version__}|" in cef_txt

        req_sarif = urllib.request.Request(f"http://127.0.0.1:{port}/api/runs/{run_id}/export/sarif", headers=headers)
        with urllib.request.urlopen(req_sarif, timeout=3.0) as r:
            sarif_obj = json.loads(r.read().decode("utf-8"))
        assert sarif_obj["version"] == "2.1.0"
    finally:
        srv.shutdown()
