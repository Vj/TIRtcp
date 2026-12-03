from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.modules.tirnet.compliance_and_scoring import compute_infrastructure_score
from analyzer.modules.tirnet.integrated_runner import run_integrated_tirnet_tirad
from analyzer.modules.tirnet.ollama_triage import (
    is_loopback_ollama_url,
    run_local_ollama_triage,
    scrub_prompt_text,
)


def _sample_findings() -> list[Finding]:
    return [
        Finding(
            check_id="TIRAD-ADCS-001",
            title="ADCS ESC1 Vulnerable Template",
            category="TIRad ADCS",
            status=FindingStatus.FAIL,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            affected_asset="corp.local",
            summary="Template allows enrollee SAN with password=SuperSecretValue123",
            evidence={},
            remediation="Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT.",
        ),
        Finding(
            check_id="TIRNET-SMB-001",
            title="SMB Signing Not Required",
            category="TIRnet SMB",
            status=FindingStatus.FAIL,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            affected_asset="fs01.corp.local",
            summary="SMB signing disabled on file server.",
            evidence={},
            remediation="Require SMB signing via GPO.",
        ),
    ]


def test_ollama_loopback_privacy_guard_and_secret_scrubbing() -> None:
    assert is_loopback_ollama_url("http://127.0.0.1:11434") is True
    assert is_loopback_ollama_url("http://localhost:11434") is True
    assert is_loopback_ollama_url("https://api.external-cloud.example") is False

    scrubbed = scrub_prompt_text("auth password=MySecretPassword99 token=abc123456")
    assert "MySecretPassword99" not in scrubbed
    assert "abc123456" not in scrubbed

    findings = _sample_findings()
    res = run_local_ollama_triage(
        findings,
        compute_infrastructure_score(findings),
        ollama_url="https://10.99.99.99:11434",
    )
    assert res["mode"] == "deterministic_offline_fallback"
    assert "Blocked non-loopback" in res["fallback_reason"]


def test_ollama_live_mock_endpoint_and_report_integration(tmp_path: Path) -> None:
    captured_prompts: list[str] = []

    class _MockOllama(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln).decode("utf-8")
            body = json.loads(raw)
            captured_prompts.append(body.get("prompt", ""))
            inner = json.dumps({
                "executive_narrative": "Domain faces critical ADCS ESC1 and SMB relay exposure requiring immediate hardening.",
                "top_attack_chain": "TIRNET-SMB-001 -> TIRAD-ADCS-001 -> Domain Admin compromise",
                "immediate_actions": [
                    "TIRAD-ADCS-001: Disable enrollee-supplied SAN on vulnerable template.",
                    "TIRNET-SMB-001: Enforce SMB signing via GPO.",
                ],
            })
            resp = json.dumps({"model": body.get("model"), "response": inner, "done": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockOllama)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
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

        artifacts, _ = run_integrated_tirnet_tirad(
            engagement_id="ENG-OLLAMA-01",
            out_dir=tmp_path / "out",
            assessment_mode="auth",
            tirad_offline_bundle=ad_file,
            enable_ai_triage=True,
            ollama_url=f"http://127.0.0.1:{port}",
            ollama_model="llama3.1:8b",
        )

        assert artifacts["ai_triage"]["mode"] == "local_ollama_llm"
        assert "ADCS ESC1" in artifacts["ai_triage"]["executive_narrative"]
        assert captured_prompts and "SuperSecretValue123" not in captured_prompts[0]

        exec_html = Path(artifacts["executive_html"]).read_text(encoding="utf-8")
        assert 'id=\'tirtcp-ai-triage\'' in exec_html
        assert "TIRAD-ADCS-001" in exec_html
    finally:
        srv.shutdown()


def test_ollama_unreachable_port_falls_back_cleanly() -> None:
    findings = _sample_findings()
    res = run_local_ollama_triage(
        findings,
        compute_infrastructure_score(findings),
        ollama_url="http://127.0.0.1:1",
        timeout=1.0,
    )
    assert res["mode"] == "deterministic_offline_fallback"
    assert res["executive_narrative"]
    assert len(res["immediate_actions"]) >= 1
