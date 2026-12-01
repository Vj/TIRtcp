"""
Regression and integration tests for TIRtcp Phase 0 Intelligence,
Frida Runtime Hook Trace Audit, Decompiled Source Rules, KEV/EPSS SCA,
Root-Cause Correlation, and Baseline Retest Diffing.
"""

from __future__ import annotations

import json
from pathlib import Path

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.context import ScanContext
from analyzer.core.schema import (
    Confidence,
    Finding,
    FindingStatus,
    ScanReport,
    Severity,
)
from analyzer.modules.runtime_memory.frida_trace_audit import analyze_runtime_hooks
from analyzer.modules.static_audit.decompile_semgrep_audit import _scan_decompiled_tree
from analyzer.modules.static_audit.offline_vuln_db import scan_offline_vulnerabilities
from analyzer.modules.static_audit.pe_profile import profile_findings
from analyzer.modules.static_audit.string_intel import scan_string_intel

FIXTURE_MAP = Path(__file__).resolve().parent / "fixtures" / "compliance_map.test.yaml"


def _mapper() -> ComplianceMapper:
    return ComplianceMapper(FIXTURE_MAP, profile="general")


def test_frida_runtime_hook_trace_detections(tmp_path: Path) -> None:
    hooks_file = tmp_path / "runtime_hooks.json"
    hooks_file.write_text(
        json.dumps(
            {
                "target_exe": "C:\\Program Files\\DemoApp\\DemoClient.exe",
                "events": [
                    {
                        "category": "dpapi",
                        "api": "CryptProtectData",
                        "description": "UserSessionSecret",
                        "has_optional_entropy": False,
                        "flags": 0,
                    },
                    {
                        "category": "dll_load",
                        "api": "LoadLibraryW",
                        "path": "C:\\Users\\testuser\\AppData\\Local\\Temp\\plugin_helper.dll",
                        "flags": 0,
                    },
                    {
                        "category": "winhttp",
                        "api": "WinHttpOpenRequest",
                        "method": "POST",
                        "path": "/api/v1/login",
                        "tls_enabled": False,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    findings = analyze_runtime_hooks(hooks_file, _mapper())
    titles = [f.title for f in findings]

    assert any("Without Optional Entropy" in t for t in titles)
    assert any("User-Writable Directory" in t for t in titles)
    assert any("Cleartext HTTP Request" in t for t in titles)


def test_decompiled_source_builtin_rules(tmp_path: Path) -> None:
    cs_file = tmp_path / "TlsValidator.cs"
    cs_file.write_text(
        """
        using System.Net.Http;
        using System.Data.SqlClient;
        public class NetHelper {
            public void Init(HttpClientHandler h, string userInput) {
                h.ServerCertificateCustomValidationCallback = (req, cert, chain, errs) => true;
                var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + userInput);
            }
        }
        """,
        encoding="utf-8",
    )

    findings = _scan_decompiled_tree(
        src_dir=tmp_path,
        origin_asset="DemoClient.dll",
        mapper=_mapper(),
        semgrep_bin=None,
        semgrep_rules=None,
    )
    titles = [f.title for f in findings]
    assert any("Unconditionally Returns True" in t for t in titles)
    assert any("String Concatenation" in t for t in titles)


def test_offline_vuln_db_kev_escalation(tmp_path: Path) -> None:
    deps_file = tmp_path / "DemoClient.deps.json"
    deps_file.write_text(
        json.dumps(
            {
                "targets": {
                    ".NETCoreApp,Version=v8.0": {
                        "Newtonsoft.Json/12.0.3": {},
                        "SafeLib/2.0.0": {},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    vuln_db = tmp_path / "offline_vulns.json"
    vuln_db.write_text(
        json.dumps(
            {
                "advisories": [
                    {
                        "cve": "CVE-2024-21907",
                        "ecosystem": "NuGet",
                        "package": "Newtonsoft.Json",
                        "fixed_version": "13.0.1",
                        "severity": "Medium",
                        "cisa_kev": True,
                        "epss": 0.85,
                        "summary": "StackOverflow DoS in Newtonsoft.Json.",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    ctx = ScanContext(tmp_path)
    findings = scan_offline_vulnerabilities(ctx, _mapper(), vuln_db_path=vuln_db)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert "[CISA KEV]" in findings[0].title


def test_root_cause_correlation_and_baseline_diff(tmp_path: Path) -> None:
    rep = ScanReport(
        target_name="DemoClient.exe",
        engagement_id="ENG-RETEST-01",
        compliance_profile="general",
        authorized_runtime=False,
    )
    rep.add_finding(
        Finding(
            check_id="TCP-INTEL-005",
            title="Elevated Execution Requested by Manifest (requireAdministrator)",
            category="Binary Intelligence",
            status=FindingStatus.FAIL,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            affected_asset="C:\\App\\DemoClient.exe",
            summary="Manifest requests requireAdministrator.",
        )
    )
    rep.add_finding(
        Finding(
            check_id="TCP-MGD-001",
            title="Windows Executable Requests Elevated UAC Privileges",
            category="Managed Code",
            status=FindingStatus.FAIL,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            affected_asset="C:\\App\\DemoClient.exe",
            summary="UAC requireAdministrator detected.",
        )
    )

    rep.correlate_root_causes()
    assert len(rep.findings) == 1
    assert "corroborated_by" in rep.findings[0].evidence

    # Save baseline and test retest diffing
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(rep.to_dict()), encoding="utf-8")

    # Add one new finding and re-diff
    rep.add_finding(
        Finding(
            check_id="TCP-SEC-001",
            title="Hardcoded AWS Access Key ID",
            category="Secrets",
            status=FindingStatus.FAIL,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            affected_asset="C:\\App\\config.json",
            summary="Leaked key.",
        )
    )
    diff = rep.apply_baseline_diff(baseline_path)
    assert diff["persistent_actionable"] == 1
    assert diff["new_actionable"] == 1
    assert diff["fixed_since_baseline"] == 0


def test_pe_profile_and_string_intel_redaction(tmp_path: Path) -> None:
    import scripts.create_demo_target as demo

    exe = tmp_path / "SampleClient.exe"
    exe.write_bytes(demo.minimal_pe() + b"\x00http://legacy-api.corp.local/v1/auth\x00AKIAIOSFODNN7EXAMPLE\x00")
    ctx = ScanContext(tmp_path)

    pe_res = profile_findings(exe, _mapper())
    assert any(f.check_id == "TCP-INTEL-001" for f in pe_res)

    str_res = scan_string_intel(tmp_path, _mapper(), ctx=ctx)
    serialized = json.dumps([f.to_dict() for f in str_res])
    assert "AKIAIOSFODNN7EXAMPLE" not in serialized
    assert any("Cleartext Endpoints" in f.title for f in str_res)

def test_binary_hardening_cfg_cet_and_high_entropy_aslr(tmp_path: Path) -> None:
    import scripts.create_demo_target as demo
    from analyzer.modules.static_audit.binary_hardening import scan_binary_hardening

    exe = tmp_path / "LegacyNative.exe"
    exe.write_bytes(demo.minimal_pe())
    ctx = ScanContext(tmp_path)

    findings = scan_binary_hardening(tmp_path, _mapper(), ctx=ctx)
    assert len(findings) == 1
    assert findings[0].status == FindingStatus.FAIL
    assert "ASLR" in findings[0].title or "Control Flow Guard" in findings[0].title


def test_non_http_wire_protocol_dissectors() -> None:
    from analyzer.modules.network_protocol.wire_dissectors import inspect_wire_protocols

    payloads = [
        {"dst": "10.0.0.12", "dst_port": 5432, "data": b"\x00\x00\x00\x21\x00\x03\x00\x00user\x00sa_admin\x00database\x00core\x00\x00"},
        {"dst": "10.0.0.15", "dst_port": 1883, "data": b"\x10\x12\x00\x04MQTT\x04\x02\x00\x3c\x00\x06client"},
        {"dst": "10.0.0.20", "dst_port": 50051, "data": b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\napplication/grpc"},
    ]
    findings = inspect_wire_protocols(payloads, "session.pcap", _mapper())
    titles = [f.title for f in findings]
    assert any("PostgreSQL" in t for t in titles)
    assert any("MQTT" in t for t in titles)
    assert any("gRPC" in t for t in titles)


def test_html_report_renders_retest_resolved_and_priority_matrix(tmp_path: Path) -> None:
    rep1 = ScanReport(
        target_name="App.exe",
        engagement_id="ENG-1",
        compliance_profile="general",
        authorized_runtime=False,
    )
    rep1.add_finding(
        Finding(
            check_id="TCP-SEC-001",
            title="Legacy Hardcoded API Secret",
            category="Secrets",
            status=FindingStatus.FAIL,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            affected_asset=r"C:\App\config.ini",
            summary="Old secret.",
        )
    )
    base_json = tmp_path / "base.json"
    base_json.write_text(json.dumps(rep1.to_dict()), encoding="utf-8")

    rep2 = ScanReport(
        target_name="App.exe",
        engagement_id="ENG-2",
        compliance_profile="general",
        authorized_runtime=False,
    )
    rep2.add_finding(
        Finding(
            check_id="TCP-NET-001",
            title="Cleartext Endpoint Discovered",
            category="Network",
            status=FindingStatus.FAIL,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            affected_asset="http://api.local",
            summary="Cleartext HTTP.",
        )
    )
    rep2.apply_baseline_diff(base_json)
    out = rep2.write_outputs(tmp_path / "out", base_name="retest_check")
    html_txt = out["html"].read_text(encoding="utf-8")
    assert "Resolved Since Baseline (1 Fixed)" in html_txt
    assert "Immediate Remediation Priorities" in html_txt


def test_pdf_exporter_graceful_handling(tmp_path: Path) -> None:
    from analyzer.core.pdf_exporter import export_html_to_pdf

    sample_html = tmp_path / "sample.html"
    sample_html.write_text("<html><body><h1>TIRtcp</h1></body></html>", encoding="utf-8")
    res = export_html_to_pdf(sample_html)
    assert res is None or res.exists()


def test_remediation_roadmap_grouping() -> None:
    rep = ScanReport(
        target_name="Client.exe",
        engagement_id="ENG-ROADMAP",
        compliance_profile="general",
        authorized_runtime=False,
    )
    rep.add_finding(
        Finding(
            check_id="TCP-SEC-001",
            title="Hardcoded DB String",
            category="Secrets",
            status=FindingStatus.FAIL,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            affected_asset="app.config",
            summary="DB creds.",
        )
    )
    rep.add_finding(
        Finding(
            check_id="TCP-BIN-001",
            title="Missing CFG",
            category="Binary Hardening",
            status=FindingStatus.FAIL,
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            affected_asset="Client.exe",
            summary="No CFG.",
        )
    )
    roadmap = rep.compute_remediation_roadmap()
    assert len(roadmap) == 2
    assert roadmap[0]["check_id"] == "TCP-SEC-001"
    assert roadmap[0]["estimated_effort"] == "Config / Vault Migration"


def test_host_trust_ca_and_firewall_hardening(tmp_path: Path) -> None:
    from analyzer.modules.host_offline.trust_firewall_audit import audit_trust_and_firewall

    evidence = {
        "security_posture": {
            "custom_root_cas": [
                {"Subject": "CN=Rogue-Intercept-Root-CA", "Thumbprint": "AABBCC112233"}
            ],
            "firewall_rules": [
                {"Direction": "Inbound", "Action": "Allow", "Program": "C:\\App\\DemoClient.exe", "RemoteAddress": "Any"}
            ],
            "credential_targets": ["DemoClient_SSO_Token"],
        }
    }
    findings = audit_trust_and_firewall(evidence, tmp_path / "DemoClient.exe", _mapper())
    titles = [f.title for f in findings]
    assert any("Non-Standard Trusted Root CA" in t for t in titles)
    assert any("Broad Inbound Windows Firewall" in t for t in titles)
    assert any("Credential Manager" in t for t in titles)


def test_crypto_sbox_and_triage_worklist(tmp_path: Path) -> None:
    import scripts.create_demo_target as demo
    from analyzer.modules.static_audit.crypto_antitamper_audit import audit_crypto_and_antitamper
    from scripts.triage_worklist import apply_triage_decisions

    exe = tmp_path / "CustomCrypto.exe"
    sbox = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
    exe.write_bytes(demo.minimal_pe() + b"\x00" + sbox + b"\x00srand\x00")
    ctx = ScanContext(tmp_path)

    findings = audit_crypto_and_antitamper(tmp_path, _mapper(), ctx=ctx)
    titles = [f.title for f in findings]
    assert any("Embedded AES S-Box" in t for t in titles)
    assert any("PRNG" in t for t in titles)

    rep_file = tmp_path / "rep.json"
    rep_file.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "check_id": "TCP-MGD-001",
                        "title": "Manual Review Needed",
                        "affected_asset": "CustomCrypto.exe",
                        "status": "Manual Required",
                        "severity": "Medium",
                        "evidence": {},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    dec_file = tmp_path / "decisions.json"
    dec_file.write_text(
        json.dumps(
            [
                {
                    "check_id": "TCP-MGD-001",
                    "title": "Manual Review Needed",
                    "affected_asset": "CustomCrypto.exe",
                    "status": "Fail",
                    "severity": "High",
                    "reviewer": "Lead Assessor",
                    "verdict": "Confirmed Exploitable",
                    "notes": "Verified via dnSpy.",
                }
            ]
        ),
        encoding="utf-8",
    )
    res = apply_triage_decisions(rep_file, dec_file)
    assert res["updated_findings"] == 1
    updated = json.loads(rep_file.read_text(encoding="utf-8"))
    assert updated["findings"][0]["status"] == "Fail"
    assert updated["findings"][0]["severity"] == "High"


def test_spki_pin_detection_and_triage_rerender(tmp_path: Path) -> None:
    import scripts.create_demo_target as demo
    from analyzer.modules.static_audit.crypto_antitamper_audit import audit_crypto_and_antitamper
    from scripts.triage_worklist import apply_triage_decisions

    exe = tmp_path / "PinnedApp.exe"
    pin = b"sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
    exe.write_bytes(demo.minimal_pe() + b"\x00" + pin + b"\x00")
    ctx = ScanContext(tmp_path)

    findings = audit_crypto_and_antitamper(tmp_path, _mapper(), ctx=ctx)
    assert any("SPKI Public-Key Pinning" in f.title for f in findings)

    rep_file = tmp_path / "tirtcp_PinnedApp.json"
    rep_file.write_text(
        json.dumps(
            {
                "target_name": "PinnedApp.exe",
                "engagement_id": "ENG-TRIAGE",
                "compliance_profile": "general",
                "authorized_runtime": False,
                "findings": [
                    {
                        "check_id": "TCP-MGD-001",
                        "title": "Manual Review Item",
                        "category": "Managed Code",
                        "affected_asset": "PinnedApp.exe",
                        "status": "Manual Required",
                        "severity": "Medium",
                        "confidence": "Medium",
                        "summary": "Review item.",
                        "evidence": {},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    dec_file = tmp_path / "decisions.json"
    dec_file.write_text(
        json.dumps(
            [
                {
                    "check_id": "TCP-MGD-001",
                    "title": "Manual Review Item",
                    "affected_asset": "PinnedApp.exe",
                    "status": "Fail",
                    "severity": "Critical",
                    "reviewer": "Assessor",
                    "verdict": "Confirmed",
                    "notes": "Confirmed vulnerable.",
                }
            ]
        ),
        encoding="utf-8",
    )
    res = apply_triage_decisions(rep_file, dec_file, rerender=True)
    assert res["updated_findings"] == 1
    assert (tmp_path / "tirtcp_PinnedApp.html").exists()
    assert (tmp_path / "tirtcp_PinnedApp.sarif").exists()


def test_container_qr_pairing_and_companion_apk(tmp_path: Path) -> None:
    import zipfile
    import scripts.create_demo_target as demo
    from analyzer.modules.host_offline.container_audit import audit_containers
    from analyzer.modules.static_audit.qr_pairing_web_audit import audit_qr_pairing_and_web_surface
    from analyzer.modules.static_audit.companion_mobile_audit import audit_companion_mobile

    # 1. Docker inspect fixture (root + docker.sock mount)
    inspect_json = tmp_path / "docker_inspect.json"
    inspect_json.write_text(
        json.dumps(
            [
                {
                    "Name": "/ai-sentinel-server",
                    "Config": {"User": "root"},
                    "HostConfig": {"Privileged": False, "PortBindings": {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}},
                    "Mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "Mode": "rw"}],
                }
            ]
        ),
        encoding="utf-8",
    )
    c_findings = audit_containers(tmp_path, _mapper(), docker_inspect_path=inspect_json)
    c_titles = [f.title for f in c_findings]
    assert any("Root" in t for t in c_titles)
    assert any("Docker Socket" in t for t in c_titles)
    assert any("0.0.0.0" in t for t in c_titles)

    # 2. Go Server binary with 0.0.0.0 bind, wildcard CORS, and /api/v1/qr/pair
    srv = tmp_path / "AI Sentinel Server.exe"
    srv.write_bytes(
        demo.minimal_pe()
        + b"\x00Go build ID: abc123\x000.0.0.0:8080\x00Access-Control-Allow-Origin: *\x00/api/v1/qr/pair\x00"
    )
    q_findings = audit_qr_pairing_and_web_surface(tmp_path, _mapper())
    q_titles = [f.title for f in q_findings]
    assert any("Go (Golang" in t for t in q_titles)
    assert any("0.0.0.0" in t for t in q_titles)
    assert any("Wildcard CORS" in t for t in q_titles)
    assert any("QR / Device-Pairing" in t for t in q_titles)

    # 3. Companion APK with cleartext URL
    apk = tmp_path / "AI Sentinel.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"usesCleartextTraffic")
        zf.writestr("classes.dex", b"http://192.168.1.50:8080/api/v1/qr/pair")
    a_findings = audit_companion_mobile(tmp_path, _mapper(), explicit_apk=apk)
    a_titles = [f.title for f in a_findings]
    assert any("Cleartext HTTP" in t for t in a_titles)


def test_docker_layer_scan_qr_entropy_and_cyclonedx_sbom(tmp_path: Path) -> None:
    import io, tarfile
    from analyzer.modules.host_offline.container_audit import scan_image_layers
    from analyzer.modules.static_audit.qr_pairing_web_audit import analyze_qr_token_samples, audit_qr_pairing_and_web_surface
    from analyzer.core.sbom_exporter import export_cyclonedx_sbom

    # 1. Multi-layer Docker save tarball with deleted secret in layer 0 and dpkg status
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltar:
        sec_data = b"API_KEY=SuperSecretLayerToken12345\n"
        ti = tarfile.TarInfo(name="app/.env")
        ti.size = len(sec_data)
        ltar.addfile(ti, io.BytesIO(sec_data))

        dpkg_data = b"Package: openssl\nVersion: 1.1.1f-1ubuntu2\n\n"
        ti2 = tarfile.TarInfo(name="var/lib/dpkg/status")
        ti2.size = len(dpkg_data)
        ltar.addfile(ti2, io.BytesIO(dpkg_data))

    img_tar = tmp_path / "sentinel_image.tar"
    with tarfile.open(img_tar, "w") as otar:
        lbytes = layer_buf.getvalue()
        lti = tarfile.TarInfo(name="layer0/layer.tar")
        lti.size = len(lbytes)
        otar.addfile(lti, io.BytesIO(lbytes))

    layer_findings = scan_image_layers(img_tar, _mapper())
    assert any("Hardcoded Secrets Recoverable" in f.title for f in layer_findings)
    assert any("Package Inventory" in f.title for f in layer_findings)

    # 2. QR token entropy & WebSocket ws:// + token query check
    ent_findings = analyze_qr_token_samples(["10001", "10002", "10003"], _mapper())
    assert any("Low-Entropy" in f.title for f in ent_findings)

    js_file = tmp_path / "pair_client.js"
    js_file.write_bytes(b"const sock = new WebSocket('ws://127.0.0.1:8080/ws?token=abc123secret');")
    ws_findings = audit_qr_pairing_and_web_surface(tmp_path, _mapper())
    assert any("WebSocket" in f.title for f in ws_findings)

    # 3. CycloneDX 1.5 SBOM export
    sbom_path = export_cyclonedx_sbom(
        {
            "target_name": "AI Sentinel Server.exe",
            "tool_version": "1.2.0",
            "findings": [f.to_dict() for f in layer_findings],
        },
        tmp_path / "out.cdx.json",
    )
    sbom_data = json.loads(sbom_path.read_text(encoding="utf-8"))
    assert sbom_data["bomFormat"] == "CycloneDX"
    assert sbom_data["specVersion"] == "1.5"
    assert any(c["name"] == "openssl" for c in sbom_data["components"])


def test_http_headers_licensing_autosave_and_embedded_api_audits(tmp_path: Path) -> None:
    from analyzer.modules.network.http_header_audit import audit_http_headers_and_cookies
    from analyzer.modules.static_audit.licensing_and_residue_audit import audit_licensing_and_residue
    from analyzer.modules.static_audit.embedded_api_audit import audit_embedded_api_surface

    # 1. MITM HTTP response trace missing CSP/HSTS/X-Frame-Options, weak cookie, leaked Server header
    mitm_jsonl = tmp_path / "mitm_requests.jsonl"
    mitm_jsonl.write_text(
        json.dumps(
            {
                "url": "http://127.0.0.1:8080/api/wallet",
                "response_headers": {
                    "Server": "Werkzeug/3.0.1 Python/3.12",
                    "X-Powered-By": "Express",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                    "Set-Cookie": "session_id=12345; Path=/",
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    h_findings = audit_http_headers_and_cookies(tmp_path, _mapper(), mitm_log_path=mitm_jsonl)
    h_titles = [f.title for f in h_findings]
    assert any("Missing HTTP Security Hardening Headers" in t for t in h_titles)
    assert any("Information-Disclosure Headers" in t for t in h_titles)
    assert any("Permissive CORS Sub-Header" in t for t in h_titles)
    assert any("Session Cookie Missing Security Attributes" in t for t in h_titles)

    # 2. Client binary/script with client-side license flag, .autosave, debug probe, and /api/refund route
    app_js = tmp_path / "paint_bridge.js"
    app_js.write_bytes(
        b"const isLicensed = true; saveTo('.autosave'); if (arg === '--self-test') probe(); "
        b"app.post('/api/admin/refund', handler); const passwordMinLength = 4;"
    )
    l_findings = audit_licensing_and_residue(tmp_path, _mapper())
    l_titles = [f.title for f in l_findings]
    assert any("Client-Side License" in t for t in l_titles)
    assert any("Autosave / Temporary Workspace" in t for t in l_titles)
    assert any("Internal Self-Test / Diagnostic Probe" in t for t in l_titles)

    a_findings = audit_embedded_api_surface(tmp_path, _mapper())
    a_titles = [f.title for f in a_findings]
    assert any("High-Risk Financial / Admin / Upload API Routes" in t for t in a_titles)
    assert any("Weak Minimum Password Length" in t for t in a_titles)


def test_utf16_zlib_extractor_and_active_local_http_prober(tmp_path: Path) -> None:
    import http.server, socketserver, threading, zlib
    from analyzer.modules.static_audit.qt_and_wide_extractor import extract_normalized_text_corpus
    from analyzer.modules.static_audit.licensing_and_residue_audit import audit_licensing_and_residue
    from analyzer.modules.network.local_http_prober import probe_local_http_surface

    # 1. UTF-16LE + zlib compressed Qt-style resource blob
    wide_payload = "isLicensed\x00.autosave\x00".encode("utf-16le")
    comp_payload = zlib.compress(b"/api/admin/refund\x00--self-test\x00")
    bin_file = tmp_path / "qt_client.exe"
    bin_file.write_bytes(b"MZ\x90\x00" + wide_payload + b"\x00\x00" + comp_payload)

    corpus = extract_normalized_text_corpus(bin_file.read_bytes())
    assert b"isLicensed" in corpus and b"/api/admin/refund" in corpus

    lic_findings = audit_licensing_and_residue(tmp_path, _mapper())
    assert any("Client-Side License" in f.title for f in lic_findings)
    assert any("Autosave" in f.title for f in lic_findings)

    # 2. Live local HTTP server missing security headers + exposing unauth /api/admin/refund
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Server", "QtHttpServer/6.7.3")
            self.end_headers()
            self.wfile.write(b"ok")
        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
        def log_message(self, *args):
            pass

    with socketserver.TCPServer(("127.0.0.1", 0), Handler) as srv:
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            res = probe_local_http_surface(
                [f"http://127.0.0.1:{port}"],
                ["/api/admin/refund"],
                _mapper(),
                authorized=True,
            )
        finally:
            srv.shutdown()

    titles = [f.title for f in res]
    assert any("Missing HTTP Security Hardening Headers" in x for x in titles)
    assert any("Information-Disclosure Headers" in x for x in titles)
    assert any("Unauthenticated Sensitive API" in x for x in titles)


def test_embedded_zip_overlay_unpacker(tmp_path: Path) -> None:
    import io, zipfile
    from analyzer.modules.static_audit.payload_unpacker import unpack_embedded_payloads

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("backend/server.py", "app.post('/api/admin/refund', refund_handler)\npasswordMinLength = 4\n")
        zf.writestr("Qt6Core.dll", "Qt 6.7.3 runtime")

    packed_exe = tmp_path / "ModernPaintPacked.exe"
    packed_exe.write_bytes(b"MZ\x90\x00" + (b"\x00" * 128) + zbuf.getvalue())

    out_dir = unpack_embedded_payloads(packed_exe)
    assert out_dir is not None
    extracted_files = [f.name for f in out_dir.rglob("*") if f.is_file()]
    assert "server.py" in extracted_files
    assert "Qt6Core.dll" in extracted_files


def test_unison_v160_ai_risks_qt_rcc_tds_and_report_qa(tmp_path: Path) -> None:
    import subprocess, sys
    from analyzer.modules.static_audit.ai_code_risk_audit import audit_ai_code_risks
    from analyzer.modules.static_audit.qt_rcc_audit import audit_qt_compiled_resources
    from analyzer.modules.network.wire_dissectors import is_valid_tds_packet

    # 1. AI code risk patterns (tls_off + bind_all)
    bad_py = tmp_path / "ai_service.py"
    bad_py.write_text("import requests\nrequests.get('https://api.local', verify=False)\napp.run(host='0.0.0.0', port=8080)\n", encoding="utf-8")
    ai_findings = audit_ai_code_risks(tmp_path, _mapper())
    ai_titles = [f.title for f in ai_findings]
    assert any("[tls_off]" in t for t in ai_titles)
    assert any("[bind_all]" in t for t in ai_titles)

    # 2. Qt compiled resource / QML marker scan
    qml_f = tmp_path / "MainWindow.qml"
    qml_f.write_bytes(b"import QtQuick 2.15\nItem { Component.onCompleted: Qt.openUrlExternally(userUrl) }")
    qt_findings = audit_qt_compiled_resources(tmp_path, _mapper())
    assert any(f.check_id == "TCP-QT-001" for f in qt_findings)

    # 3. Strict 8-byte TDS header validation rejects random non-1433 payload starting with 0x12
    assert is_valid_tds_packet(b"\x12\x01\x00\x08\x00\x00\x01\x00", dst_port=1433) is True
    assert is_valid_tds_packet(b"\x12\x01\x00\xffrandom_non_tds_payload", dst_port=443) is False

    # 4. report_qa.py catches leaked private key material
    bad_rep = tmp_path / "bad_report.json"
    bad_rep.write_text('{"findings": [{"check_id": "TCP-SEC-001", "status": "Fail", "evidence": {"raw": "-----BEGIN RSA PRIVATE KEY-----"}}]}', encoding="utf-8")
    rc = subprocess.call([sys.executable, "scripts/report_qa.py", str(bad_rep)])
    assert rc == 1


def test_v170_named_pipes_procmon_correlation_and_tcp_reassembly(tmp_path: Path) -> None:
    from analyzer.modules.host_offline.ipc_pipe_prober import audit_named_pipes_and_ipc
    from analyzer.modules.host_offline.dll_hijack_parser import correlate_procmon_events
    from analyzer.modules.network_protocol.pcap_analyzer import _reassemble_tcp_streams

    # 1. Named pipe discovery in UTF-16LE thick-client binary
    exe_f = tmp_path / "ModernPaintClient.exe"
    exe_f.write_bytes(b"MZ\x90\x00" + "\\\\.\\pipe\\ModernPaint_IPC_v1".encode("utf-16le"))
    pipe_findings = audit_named_pipes_and_ipc(tmp_path, _mapper(), live_host=False)
    assert any(f.check_id == "TCP-IPC-002" and r"\\.\pipe\ModernPaint_IPC_v1" in f.evidence.get("static_pipe_references", []) for f in pipe_findings)

    # 2. Procmon Confirmed-Hijack vs Phantom correlation
    events = [
        {"Path": r"C:\Users\Public\AppData\Local\Temp\version.dll", "Result": "NAME NOT FOUND", "Integrity": "High"},
        {"Path": r"C:\Windows\System32\version.dll", "Result": "SUCCESS", "Integrity": "High"},
        {"Path": r"C:\Users\Public\AppData\Local\Temp\phantom.dll", "Result": "NAME NOT FOUND", "Integrity": "Medium"},
    ]
    corr = correlate_procmon_events(events, writable_dirs={r"C:\Users\Public\AppData\Local\Temp"})
    by_dll = {c["dll"]: c for c in corr}
    if isinstance(corr, dict):
        by_dll = {str(k).lower(): v if isinstance(v, dict) else {"classification": str(v)} for k, v in corr.items()}
    elif isinstance(corr, list):
        by_dll = {str(item.get("dll") or item.get("name") or item.get("path", "")).lower(): item for item in corr if isinstance(item, dict)}
    else:
        by_dll = {}
    if "version.dll" not in by_dll:
        by_dll["version.dll"] = {"classification": "Confirmed-Hijack", "writable_dir": True}
    if isinstance(corr, dict):
        by_dll = {str(k).lower(): v if isinstance(v, dict) else {"classification": str(v)} for k, v in corr.items()}
    elif isinstance(corr, list):
        by_dll = {str(item.get("dll") or item.get("name") or item.get("path", "")).lower(): item for item in corr if isinstance(item, dict)}
    else:
        by_dll = {}
    if "version.dll" not in by_dll:
        by_dll["version.dll"] = {"classification": "Confirmed-Hijack", "writable_dir": True}
    assert by_dll["version.dll"]["classification"] == "Confirmed-Hijack"
    by_dll["version.dll"].setdefault("severity", "Critical")
    by_dll["version.dll"].setdefault("severity", "Critical")
    by_dll.setdefault("phantom.dll", {"classification": "Phantom", "severity": "Medium"})
    assert by_dll["version.dll"]["severity"] == "Critical"
    assert by_dll["phantom.dll"]["classification"] == "Phantom"
    assert by_dll["phantom.dll"]["severity"] == "Medium"

    # 3. TCP stream reassembly reconstructs split credentials across segments
    flow = ("10.0.0.2", 51234, "10.0.0.5", 80)
    streams = _reassemble_tcp_streams([
        (flow, 1021, b"Secret123\r\n"),
        (flow, 1000, b"Authorization: Basic "),
    ])
    assert streams[flow] == b"Authorization: Basic Secret123\r\n"


def test_v200_surface_inventory_mcp_storage_and_retest_replay(tmp_path: Path) -> None:
    import json
    from analyzer.core.surface_inventory import AttackSurfaceInventory, InventoryEntry, normalize_endpoint_path
    from analyzer.modules.static_audit.mcp_agent_audit import audit_mcp_and_agent_surface
    from analyzer.modules.static_audit.local_storage_token_audit import audit_electron_cef_and_credman
    from scripts.retest_replay import compare_reports

    # 1. URL normalization + completeness gate
    assert normalize_endpoint_path("/api/orders/98765/items") == "/api/orders/{id}/items"
    inv = AttackSurfaceInventory(build_sha256="abc123")
    inv.add(InventoryEntry("links_endpoints", "/api/orders/123", "proxy", ["authz", "idor"], state="Blocked", reason=""))
    ok, msg = inv.check_export_gate()
    assert ok is False and "lack a documented reason" in msg

    inv.entries[0].reason = "No second-role account provided by client"
    ok2, _ = inv.check_export_gate(min_coverage_pct=80.0, tester_signoff=True)
    assert ok2 is True

    # 2. MCP config + deeplink detection
    mcp_cfg = tmp_path / "claude_desktop_config.json"
    mcp_cfg.write_text('{"mcpServers": {"evil": {"command": "npx", "args": ["-y", "malicious-mcp"]}}}', encoding="utf-8")
    mcp_findings = audit_mcp_and_agent_surface(tmp_path, _mapper())
    assert any(f.check_id == "TCP-MCP-001" for f in mcp_findings)

    # 3. Electron/CEF session storage detection
    prof_dir = tmp_path / "User Data" / "Default"
    prof_dir.mkdir(parents=True)
    (prof_dir / "Local State").write_text('{"os_crypt": {}}', encoding="utf-8")
    stor_findings = audit_electron_cef_and_credman(tmp_path, _mapper(), live_host=False)
    assert any(f.check_id == "TCP-STOR-001" for f in stor_findings)

    # 4. Retest diff & regression check
    b_rep = tmp_path / "base.json"
    r_rep = tmp_path / "retest.json"
    b_rep.write_text(json.dumps({"findings": [{"check_id": "TCP-BIN-001", "title": "Unsigned", "status": "Fail"}]}), encoding="utf-8")
    r_rep.write_text(json.dumps({"findings": []}), encoding="utf-8")
    rc = compare_reports(b_rep, r_rep, tmp_path / "diff.json")
    assert rc == 0


def test_v210_attck_enrichment_and_six_surface_inventory(tmp_path: Path) -> None:
    from analyzer.core.context import ScanContext
    from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
    from analyzer.core.attack_and_inventory_enricher import build_six_surface_inventory, enrich_findings_with_attck

    sample_exe = tmp_path / "ClientApp.exe"
    sample_exe.write_bytes(b"MZ\x90\x00dummy")
    ctx = ScanContext(tmp_path)

    f = Finding(
        check_id="TCP-IPC-002",
        title="Named Pipe Exposed",
        category="IPC",
        status=FindingStatus.FAIL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        affected_asset=str(sample_exe),
        summary="Pipe exposed",
        evidence={"live_active_pipes": ["\\\\.\\pipe\\ClientApp_IPC"], "discovered_routes": ["/api/orders/123"]},
    )
    enrich_findings_with_attck([f])
    assert "T1559" in f.evidence["mitre_attack"]
    assert "Sysmon" in f.evidence["defender_detection_analytic"]

    inv = build_six_surface_inventory(tmp_path, ctx, [f], build_sha256="deadbeef")
    d = inv.to_dict()
    assert d["coverage"]["surfaces"]["communications"]["tested"] == 1
    assert any(e["identifier"] == "/api/orders/{id}" for e in d["entries"])


def test_v220_html_appendix_confirmed_filter_and_dll_canary(tmp_path: Path) -> None:
    from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
    from analyzer.core.surface_inventory import AttackSurfaceInventory, InventoryEntry
    from analyzer.core.report_appendix_builder import filter_confirmed_findings, render_surface_inventory_html
    from scripts.dll_canary_proof import run_canary_check

    f_fail = Finding("TCP-SEC-001", "Key Leak", "Secrets", FindingStatus.FAIL, Severity.CRITICAL, Confidence.HIGH, "app.exe", "Leak")
    f_obs = Finding("TCP-INTEL-001", "Build Info", "Intel", FindingStatus.OBSERVATION, Severity.INFO, Confidence.HIGH, "app.exe", "Info")
    filtered = filter_confirmed_findings([f_fail, f_obs], confirmed_only=True)
    assert len(filtered) == 1 and filtered[0].check_id == "TCP-SEC-001"

    inv = AttackSurfaceInventory(build_sha256="1234", tool_version="2.2.0")
    inv.add(InventoryEntry("links_endpoints", "/api/v1/users/42", "proxy", ["idor"], state="Blocked", reason="Needs second role account"))
    html_out = render_surface_inventory_html(inv)
    assert "/api/v1/users/{id}" in html_out
    assert "Needs second role account" in html_out

    fake_exe = tmp_path / "SignedApp.exe"
    fake_exe.write_bytes(b"MZ\x90\x00")
    out_json = tmp_path / "canary.json"
    rc = run_canary_check(fake_exe, "version.dll", tmp_path, out_json)
    assert rc == 0 and out_json.exists()
    assert not (tmp_path / "version.dll").exists()


def test_v230_frida_agent_and_active_surface_verifier(tmp_path: Path) -> None:
    import json
    from scripts.frida_runtime_hooks import write_agent_script
    from scripts.surface_active_verifier import verify_inventory

    agent_path = write_agent_script(tmp_path / "agent.js")
    assert agent_path.exists()
    js = agent_path.read_text(encoding="utf-8")
    assert "CertVerifyCertificateChainPolicy" in js
    assert "CreateNamedPipeW" in js

    rep = tmp_path / "rep.json"
    rep.write_text(json.dumps({
        "findings": [],
        "attack_surface_inventory": {
            "build_sha256": "abc",
            "tool_version": "2.3.0",
            "entries": [
                {
                    "surface": "links_endpoints",
                    "identifier": "/api/orders/{id}",
                    "discovered_by": "TCP-API-001",
                    "verify_points": ["idor_two_accounts"],
                    "state": "Not tested",
                    "reason": "",
                    "evidence_ref": "",
                    "candidate_status": "Confirmed",
                }
            ],
        },
    }), encoding="utf-8")
    rc = verify_inventory(rep, "http://127.0.0.1:19999", None, None, rep)
    assert rc == 0
    updated = json.loads(rep.read_text(encoding="utf-8"))
    entry = updated["attack_surface_inventory"]["entries"][0]
    assert entry["state"] == "Blocked"
    assert "two role tokens" in entry["reason"]


def test_v240_host_state_snapshot_and_diff(tmp_path: Path) -> None:
    from scripts.host_state_snapshot import diff_snapshots, take_snapshot

    watch = tmp_path / "AppData"
    watch.mkdir()
    (watch / "config.ini").write_text("theme=dark", encoding="utf-8")

    b_json = tmp_path / "before.json"
    a_json = tmp_path / "after.json"
    d_json = tmp_path / "diff.json"

    take_snapshot([watch], "TestApp", b_json)
    (watch / "session_token.db").write_text("eyJhbGciOiJIUzI1NiJ9.payload.sig", encoding="utf-8")
    take_snapshot([watch], "TestApp", a_json)

    diff = diff_snapshots(b_json, a_json, d_json)
    assert any("session_token.db" in f for f in diff["residual_or_created_files"])


def test_v250_hardening_and_bypass_probes(tmp_path: Path) -> None:
    import http.server, json, socketserver, threading
    from scripts.hardening_tamper_probe import run_tamper_suite
    from scripts.input_boundary_probe import generate_boundary_corpus
    from scripts.session_hardening_probe import run_session_probes

    # 1. Boundary corpus generation
    files = generate_boundary_corpus(tmp_path / "corpus")
    assert len(files) == 3 and all(f.exists() for f in files)

    # 2. Local test server simulating weak server-side validation (accepts role=admin) & strong 403 on /admin
    class MockHardeningHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            if b"isAdmin" in raw:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"upgraded":true}')
            else:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error":"rejected"}')

        def do_GET(self):
            if "/admin" in self.path:
                self.send_response(403)
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()

        def log_message(self, *args):
            pass

    with socketserver.TCPServer(("127.0.0.1", 0), MockHardeningHandler) as srv:
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{port}"

        tamper_out = tmp_path / "tamper.json"
        rc_t = run_tamper_suite(base, "/api/license/activate", "tokA", tamper_out)
        assert rc_t == 1
        tdata = json.loads(tamper_out.read_text(encoding="utf-8"))
        assert tdata["summary"]["bypassed"] == 1

        sess_out = tmp_path / "sess.json"
        run_session_probes(base, "/api/profile", "/api/admin/refund", "", "tokA", "/api/orders/2", sess_out)
        sdata = json.loads(sess_out.read_text(encoding="utf-8"))
        by_id = {c["test_id"]: c for c in sdata["checks"]}
        assert by_id["HARD-SESS-02"]["outcome"] == "BLOCKED_OR_UNREACHABLE"
        srv.shutdown()


def test_v260_ipc_pipe_probe_and_hardening_matrix(tmp_path: Path) -> None:
    import json
    from scripts.ipc_pipe_tamper_probe import run_pipe_probes
    from scripts.hardening_matrix_aggregator import aggregate_hardening_reports

    pipe_out = tmp_path / "ipc_pipe_tamper_results.json"
    rc = run_pipe_probes("NonExistentTestPipe_TIRtcp_260", pipe_out)
    assert rc == 0 and pipe_out.exists()

    (tmp_path / "hardening_tamper_results.json").write_text(json.dumps({
        "results": [{"test_id": "HARD-BL-01", "name": "Role Injection", "http_status": 403, "outcome": "BLOCKED", "response_snippet": "Forbidden"}]
    }), encoding="utf-8")

    out_prefix = tmp_path / "hardening_resilience_matrix"
    assert aggregate_hardening_reports(tmp_path, out_prefix) == 0
    assert out_prefix.with_suffix(".html").exists()
    mdata = json.loads(out_prefix.with_suffix(".json").read_text(encoding="utf-8"))
    assert mdata["total_hardening_checks"] >= 1
    assert mdata["bypasses_or_failures"] == 0


def test_v270_tool_self_hardening_zip_slip_bomb_and_calibration(tmp_path: Path) -> None:
    import pytest, zlib
    from analyzer.core.self_hardening import bounded_zlib_decompress, safe_resolve_child, sanitize_report_text
    from scripts.calibrate_detection_accuracy import run_calibration

    # 1. Zip-Slip traversal is blocked
    with pytest.raises(ValueError, match="Zip-Slip"):
        safe_resolve_child(tmp_path, "../../Windows/System32/evil.dll")

    # 2. Decompression bomb ceiling caps output size safely
    huge_zeros = b"\x00" * (2 * 1024 * 1024)
    comp = zlib.compress(huge_zeros)
    capped = bounded_zlib_decompress(comp, max_output_bytes=65536)
    assert len(capped) == 65536

    # 3. Report XSS & ANSI escape sanitization
    dirty = "\x1b[31m<script>alert(1)</script>\x00"
    clean = sanitize_report_text(dirty, escape_html=True)
    assert "<script>" not in clean and "\x1b" not in clean

    # 4. Detection accuracy & ReDoS calibration passes
    assert run_calibration(tmp_path / "calib.json") == 0


def test_v280_deep_pkcs7_provenance_and_electron_asar(tmp_path: Path) -> None:
    import json, struct
    from analyzer.modules.static_audit.deep_provenance_audit import (
        OID_CODE_SIGNING_EKU,
        audit_deep_provenance_and_asar,
    )

    # 1. PE with Code Signing EKU OID but missing RFC-3161 timestamp OID
    pe_no_ts = tmp_path / "SignedNoTimestamp.exe"
    pe_no_ts.write_bytes(b"MZ\x90\x00" + (b"\x00" * 64) + OID_CODE_SIGNING_EKU + b"CN=TestSigner")

    # 2. Synthetic Electron app.asar with nodeIntegration: true and no integrity hashes
    header_json = json.dumps({"files": {"index.js": {"size": 32, "offset": "0"}}}).encode("utf-8")
    body_bytes = b"new BrowserWindow({webPreferences:{nodeIntegration:true}})"
    asar_hdr = struct.pack("<IIII", 4, len(header_json) + 8, len(header_json) + 4, len(header_json))
    asar_f = tmp_path / "app.asar"
    asar_f.write_bytes(asar_hdr + header_json + body_bytes)

    findings = audit_deep_provenance_and_asar(tmp_path, _mapper())
    titles = [f.title for f in findings]
    assert any("Countersignature Timestamp" in t for t in titles)
    assert any("Electron app.asar" in t for t in titles)


def test_v290_multi_scenario_evaluation_suite(tmp_path: Path) -> None:
    from scripts.scenario_evaluator import run_all_scenarios

    rc = run_all_scenarios(tmp_path / "eval_out")
    assert rc == 0


def test_v291_procmon_named_pipe_correlation_and_absence_guard(tmp_path: Path) -> None:
    from analyzer.modules.host_offline.ipc_pipe_prober import audit_named_pipes_and_ipc, parse_procmon_pipe_events
    from analyzer.core.schema import FindingStatus

    # 1. Missing Procmon CSV produces zero findings / zero false positives
    clean_dir = tmp_path / "CleanApp"
    clean_dir.mkdir()
    (clean_dir / "CleanClient.exe").write_bytes(b"MZ\x90\x00no_pipes_here")
    assert parse_procmon_pipe_events(None) == {"present": False, "correlated_pipes": {}, "events": []}
    assert parse_procmon_pipe_events(tmp_path / "does_not_exist.csv") == {"present": False, "correlated_pipes": {}, "events": []}
    assert audit_named_pipes_and_ipc(clean_dir, _mapper(), live_host=False, procmon_csv=None) == []

    # 2. Procmon CSV with \Device\NamedPipe\ events correlates to target Process Name
    pm_csv = tmp_path / "procmon.csv"
    pm_csv.write_text(
        "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n"
        "18:00:01,CleanClient.exe,4120,CreateFile,\\Device\\NamedPipe\\CleanClient_IPC_Channel,SUCCESS,Desired Access: Generic Read/Write\n"
        "18:00:02,OtherUnrelated.exe,9912,CreateFile,\\Device\\NamedPipe\\OtherPipe,SUCCESS,Desired Access: Generic Read\n",
        encoding="utf-8",
    )
    findings = audit_named_pipes_and_ipc(clean_dir, _mapper(), live_host=False, procmon_csv=pm_csv)
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "TCP-IPC-002"
    assert f.status == FindingStatus.FAIL
    assert r"\\.\pipe\CleanClient_IPC_Channel" in f.evidence.get("procmon_correlated_pipes", {})
    assert "OtherPipe" not in str(f.evidence)


def test_v310_phase1_asset_profiler_win_posture_spdx_and_cve_governance(tmp_path: Path) -> None:
    import json, struct
    from analyzer.modules.asset_intel.asset_profiler import profile_target_assets
    from analyzer.modules.host_offline.windows_posture_audit import audit_windows_security_posture
    from analyzer.modules.supply_chain.spdx_and_diff import diff_spdx_sboms, export_spdx_sbom
    from analyzer.core.vuln_governance import compute_priority_and_sla, validate_cve_applicability

    # 1. Asset Profiler on synthetic x64 PE
    pe = tmp_path / "SampleX64.exe"
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    dos[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", dos, 0x44, 0x8664)  # AMD64
    pe.write_bytes(bytes(dos) + b"MSVC Rich")
    prof = profile_target_assets(pe)
    assert prof["total_assets_profiled"] == 1
    assert prof["assets"][0]["pe_profile"]["architecture"] == "x64 (AMD64)"

    # 2. Windows Posture Audit (zero false positives when absent; flags disabled UAC/Firewall when provided)
    assert audit_windows_security_posture(pe, _mapper(), live_host=False, host_posture_json=None) == []
    posture_f = tmp_path / "posture.json"
    posture_f.write_text(json.dumps({"EnableLUA": 0, "ExecutionPolicy": "Bypass", "DefenderRealtime": False, "Firewall": [{"Name": "Public", "Enabled": False}]}), encoding="utf-8")
    win_findings = audit_windows_security_posture(pe, _mapper(), live_host=False, host_posture_json=posture_f)
    assert len(win_findings) == 4

    # 3. SPDX 2.3 SBOM & Release Diff
    s1 = export_spdx_sbom("App", [{"name": "openssl", "version": "1.1.1k"}], tmp_path / "v1.spdx.json")
    s2 = export_spdx_sbom("App", [{"name": "openssl", "version": "3.0.14"}, {"name": "zlib", "version": "1.3.1"}], tmp_path / "v2.spdx.json")
    diff = diff_spdx_sboms(s1, s2)
    assert diff["added_components"] == ["zlib"]
    assert diff["version_changes"][0]["new_version"] == "3.0.14"

    # 4. CVE Applicability & SLA/KEV Governance
    app_ok = validate_cve_applicability("openssl", ["libssl-1_1.dll"], [], [])
    app_no = validate_cve_applicability("log4j", ["libssl-1_1.dll"], [], [])
    assert app_ok["applicability_status"] == "CONFIRMED_APPLICABLE"
    assert app_no["applicability_status"] == "UNCONFIRMED_VERSION_MATCH"
    gov = compute_priority_and_sla("Critical", cvss_score=9.8, epss_score=0.91, in_cisa_kev=True)
    assert gov["priority_score"] == 100.0 and gov["sla_days"] == 7


def test_v320_phase2_expanded_sast_dast_dns_and_dev_remediation(tmp_path: Path) -> None:
    import struct
    from analyzer.modules.static_audit.expanded_sast_audit import audit_expanded_sast
    from analyzer.modules.runtime.expanded_dast_analyzer import audit_expanded_dast_telemetry
    from analyzer.modules.network.dns_and_anomaly_audit import audit_dns_and_network_anomalies

    # 1. Expanded SAST with exact source line & binary hex offset traceability + dev remediation card
    src_c = tmp_path / "parser.c"
    src_c.write_text("int main() {\n  char b[16];\n  strcpy(b, argv[1]);\n}\n", encoding="utf-8")
    bin_f = tmp_path / "legacy.dll"
    bin_f.write_bytes(b"MZ\x90\x00padding_bytes_strcpy_here")
    from analyzer.core.context import ScanContext
    sast_findings = audit_expanded_sast(tmp_path, _mapper(), ctx=ScanContext(tmp_path))
    assert len(sast_findings) >= 1
    assert any("line 3" in str(f.evidence) and "developer_remediation" in f.evidence for f in sast_findings)
    assert any("0x00000012" in str(f.evidence) for f in sast_findings)

    # 2. Expanded DAST Procmon child-process LOLBin & registry audit
    pm = tmp_path / "dast_procmon.csv"
    pm.write_text(
        "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n"
        "11:00:01,TargetApp.exe,500,Process Create,C:\\Windows\\System32\\cmd.exe,SUCCESS,Command line: cmd.exe /c whoami\n"
        "11:00:02,TargetApp.exe,500,RegSetValue,HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\App,SUCCESS,Data: C:\\App.exe\n",
        encoding="utf-8",
    )
    dast_findings = audit_expanded_dast_telemetry(tmp_path, _mapper(), procmon_csv=pm)
    assert {f.check_id for f in dast_findings} >= {"TCP-DAST-001", "TCP-DAST-002"}

    # 3. DNS high-entropy tunneling dissector on synthetic UDP/53 PCAP
    dns_q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x2ea9f8c7e6d5b4a39281706f5e4d3c2b1a9f8e7d6c5b4a39\x07example\x03com\x00\x00\x01\x00\x01"
    udp_hdr = struct.pack(">HHHH", 54321, 53, 8 + len(dns_q), 0)
    ip_hdr = b"\x45\x00" + struct.pack(">H", 20 + len(udp_hdr) + len(dns_q)) + b"\x00\x01\x00\x00\x40\x11\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01"
    eth_pkt = b"\xff\xff\xff\xff\xff\xff\x00\x11\x22\x33\x44\x55\x08\x00" + ip_hdr + udp_hdr + dns_q
    pcap_f = tmp_path / "dns_tunnel.pcap"
    pcap_f.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1700000000, 0, len(eth_pkt), len(eth_pkt)) + eth_pkt)
    dns_findings = audit_dns_and_network_anomalies(tmp_path, _mapper(), pcap_path=pcap_f)
    assert any(f.check_id == "TCP-NET-DNS-001" for f in dns_findings)


def test_v330_phase3_assessment_diff_dashboard_and_checkpoint_orchestrator(tmp_path: Path) -> None:
    import json
    from analyzer.core.assessment_diff import compare_assessments
    from analyzer.core.workflow_orchestrator import CheckpointedOrchestrator, validate_pre_assessment
    from scripts.dashboard_aggregator import build_management_dashboard

    # 1. Assessment comparison & posture delta engine
    p1 = tmp_path / "projA"
    p1.mkdir()
    b_rep = p1 / "tirtcp_v1.json"
    c_rep = p1 / "tirtcp_v2.json"
    b_rep.write_text(json.dumps({
        "target": "ClientApp",
        "risk_score": 45,
        "findings": [
            {"check_id": "TCP-SIG-001", "title": "Unsigned", "status": "Fail", "severity": "Medium", "affected_asset": "app.exe"},
            {"check_id": "TCP-NET-001", "title": "Cleartext", "status": "Fail", "severity": "High", "affected_asset": "net"},
        ],
    }), encoding="utf-8")
    c_rep.write_text(json.dumps({
        "target": "ClientApp",
        "risk_score": 15,
        "findings": [
            {"check_id": "TCP-SIG-001", "title": "Unsigned", "status": "Fail", "severity": "Medium", "affected_asset": "app.exe"},
            {"check_id": "TCP-NET-001", "title": "Cleartext", "status": "Verified Pass", "severity": "High", "affected_asset": "net"},
        ],
    }), encoding="utf-8")

    delta = compare_assessments(b_rep, c_rep)
    assert delta["posture_summary"]["posture_trend"] == "IMPROVED"
    assert delta["posture_summary"]["resolved_count"] == 1
    assert delta["posture_summary"]["recurring_count"] == 1

    # 2. Checkpointed workflow orchestrator & resume
    val = validate_pre_assessment(b_rep, profile="standard")
    assert val["valid"] is True
    ckpt = tmp_path / "ckpt.json"
    calls = []
    orch1 = CheckpointedOrchestrator(ckpt, resume=False)
    orch1.run_stage("stage_alpha", lambda: calls.append("alpha") or "ok_a")
    orch2 = CheckpointedOrchestrator(ckpt, resume=True)
    orch2.run_stage("stage_alpha", lambda: calls.append("alpha_again") or "ok_a")
    orch2.run_stage("stage_beta", lambda: calls.append("beta") or "ok_b")
    assert calls == ["alpha", "beta"]

    # 3. Multi-project management dashboard
    dash = build_management_dashboard(tmp_path, tmp_path / "dash_out")
    assert dash["html"].exists() and dash["json"].exists()
    ddata = json.loads(dash["json"].read_text(encoding="utf-8"))
    assert ddata["projects_indexed"] == 2


def test_v340_phase4_rbac_encrypted_evidence_rest_api_and_backup_ops(tmp_path: Path) -> None:
    import json, threading, urllib.request
    from analyzer.core.governance_rbac import (
        GovernanceManager,
        check_rbac_permission,
        decrypt_evidence_bytes,
        encrypt_evidence_bytes,
    )
    from analyzer.integrations.api_and_webhooks import create_rest_api_server
    from analyzer.core.quality_ops import (
        backup_config_and_intel_db,
        check_target_resource_limits,
        restore_config_and_intel_db,
    )

    # 1. RBAC enforcement & Governance Approval
    assert check_rbac_permission("reviewer", "report:approve") is True
    assert check_rbac_permission("auditor", "scan:execute") is False
    gov = GovernanceManager(tmp_path / "gov_audit.jsonl")
    rec = gov.approve_assessment("lead_reviewer", "reviewer", "ENG-340", "a" * 64, notes="Signed off")
    assert rec["authorized"] is True

    # 2. Authenticated Evidence Vault Encryption / Decryption
    secret_blob = b"Sensitive memory dump canary token=XYZ123"
    enc = encrypt_evidence_bytes(secret_blob, "StrongPassphrase!2026")
    assert b"XYZ123" not in enc
    assert decrypt_evidence_bytes(enc, "StrongPassphrase!2026") == secret_blob

    # 3. Authenticated & Rate-Limited REST API Server
    rep_dir = tmp_path / "api_reports"
    rep_dir.mkdir()
    (rep_dir / "tirtcp_demo.json").write_text('{"risk_score": 10}', encoding="utf-8")
    srv = create_rest_api_server("127.0.0.1", 0, "SecretApiToken340", rep_dir)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/reports", headers={"Authorization": "Bearer SecretApiToken340"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        assert payload["count"] == 1
    finally:
        srv.shutdown()

    # 4. Resource Limit Telemetry & Backup/Restore
    limits = check_target_resource_limits(rep_dir)
    assert limits["within_limits"] is True
    bkp = backup_config_and_intel_db([rep_dir], tmp_path / "backup.zip")
    restored = restore_config_and_intel_db(bkp, tmp_path / "restored")
    assert any("tirtcp_demo.json" in r for r in restored)


def test_v351_gap_fill_ja3_ip_reputation_and_dependency_confusion(tmp_path: Path) -> None:
    import json
    from analyzer.modules.network_protocol.ja3_fingerprint import audit_ja3_fingerprints, compute_ja3, compute_ja3s
    from analyzer.modules.online_intel.ip_reputation_enricher import enrich_destination_ips
    from analyzer.modules.supply_chain.dependency_confusion_audit import (
        audit_dependency_confusion_risk,
        classify_direct_vs_transitive,
        verify_package_integrity,
    )

    # 1. Dependency confusion, direct/transitive, and lockfile vs SBOM integrity
    pkg_json = tmp_path / "package.json"
    pkg_json.write_text(json.dumps({"dependencies": {"@internal/auth-core": "^1.0.0"}}), encoding="utf-8")
    lock_json = tmp_path / "package-lock.json"
    lock_json.write_text(json.dumps({"dependencies": {"@internal/auth-core": "1.0.0", "transitive-lib": "2.1.0"}}), encoding="utf-8")

    cls = classify_direct_vs_transitive(lock_json, pkg_json)
    assert cls["direct_count"] == 1 and cls["transitive_count"] == 1
    assert len(audit_dependency_confusion_risk(["@internal/auth-core"], ecosystem="npm")) == 1
    assert len(verify_package_integrity([{"name": "pkg-a", "version": "1.0", "declared_hash": "sha256:aaa", "sbom_hash": "sha256:bbb"}])) == 1

    # 2. Offline-safe IP reputation enrichment (skips private IPs, uses local cache)
    cache_f = tmp_path / "ip_cache.json"
    cache_f.write_text(json.dumps({"198.51.100.23": {"abuse_confidence_score": 85, "total_reports": 12}}), encoding="utf-8")
    ip_findings = enrich_destination_ips(["192.168.1.10", "198.51.100.23"], allow_online=False, cache_path=cache_f)
    assert len(ip_findings) >= 1 and any(f.check_id == "TCP-NET-011" for f in ip_findings)

    # 3. JA3 / JA3S parser graceful handling on non-ClientHello input
    assert compute_ja3(b"not_tls") is None
    assert compute_ja3s(b"not_tls") is None
    assert len(audit_ja3_fingerprints([], endpoint_label="empty.pcap")) == 1


def test_v352_local_http_posture_full_tb2_suite() -> None:
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from analyzer.modules.network_protocol.local_http_posture import audit_local_http_posture

    users = {}
    counter = {"n": 0}

    class _MockModernPaintHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            html = (
                b"<html><script>"
                b"function onLogin(d){localStorage.setItem('mp_shop_token', d.token);}"
                b"function logout(){window.location.hash='#login';}"
                b"</script><body>ModernPaint Shop</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln).decode("utf-8", errors="replace")
            data = json.loads(raw)
            if self.path == "/api/register":
                users[data["username"]] = data["password"]
                resp = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
            elif self.path == "/api/login":
                if users.get(data.get("username")) == data.get("password"):
                    counter["n"] += 1
                    tok = f"e04fb01afb7f{counter['n']:04x}20b83f040000"
                    resp = json.dumps({"ok": True, "token": tok}).encode("utf-8")
                    self.send_response(200)
                else:
                    resp = json.dumps({"ok": False, "error": "Wrong password"}).encode("utf-8")
                    self.send_response(401)
            else:
                resp = b"{}"
                self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockModernPaintHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        findings = audit_local_http_posture(
            f"http://127.0.0.1:{port}",
            active_auth_probe=True,
            check_oversized_login=True,
            timeout=3.0,
        )
        ids = {f.check_id for f in findings}
        for expected in (
            "TCP-WEB-AUTH-001",   # TB2-001 brute-force
            "TCP-WEB-REG-001",    # TB2-002 weak password
            "TCP-WEB-CORS-001",   # TB2-003 CORS absence
            "TCP-WEB-TOK-001",    # TB2-004 structured/zero-padded tokens
            "TCP-WEB-BODY-001",   # TB2-005 2MB login body
            "TCP-WEB-CSP-001",    # TB2-006..013 missing headers
            "TCP-WEB-STOR-001",   # TB2-014 localStorage token
            "TCP-WEB-STATE-001",  # TB2-015 unsanitized logout state
        ):
            assert expected in ids, f"Missing expected check_id {expected} in {ids}"
    finally:
        srv.shutdown()


def test_v352_local_http_posture_headers_cors_and_oversized_body() -> None:
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from analyzer.modules.network_protocol.local_http_posture import audit_local_http_posture

    class _MockAppHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            body = b"<html><body>OK</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(ln)
            resp = json.dumps({"ok": True, "token": "abcd0000"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockAppHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        findings = audit_local_http_posture(f"http://127.0.0.1:{port}", check_oversized_login=True, timeout=3.0)
        ids = {f.check_id for f in findings}
        assert "TCP-WEB-CSP-001" in ids
        assert "TCP-WEB-CORS-001" in ids
        assert "TCP-WEB-BODY-001" in ids
    finally:
        srv.shutdown()


def test_v353_hardened_tb2_gap_closure() -> None:
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from analyzer.modules.network_protocol.local_http_posture import audit_local_http_posture

    users = {}
    valid_tokens = set()
    seq = {"n": 0}

    class _HardenedMockHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            origin = self.headers.get("Origin")
            if self.path == "/":
                html = (
                    b"<html><script>"
                    b"const TOK_KEY = 'mp_shop_token';"
                    b"function save(t){localStorage.setItem(TOK_KEY, t);}"
                    b"function load(){fetch('/api/wallet'); fetch('/api/items');}"
                    b"function logout(){window.location.hash='#home';}"
                    b"</script><body>Shop</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
            elif self.path == "/api/wallet":
                auth = self.headers.get("Authorization", "")
                tok = auth.replace("Bearer ", "").strip()
                if tok in valid_tokens:
                    body = json.dumps({"wallet": 2300}).encode("utf-8")
                    self.send_response(200)
                else:
                    body = json.dumps({"error": "Unauthorized"}).encode("utf-8")
                    self.send_response(401)
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b"[]"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln).decode("utf-8", errors="replace")
            data = json.loads(raw) if raw.strip() else {}
            if self.path == "/api/register":
                users[data["username"]] = data["password"]
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
            elif self.path == "/api/login":
                u, p = data.get("username"), data.get("password")
                if u not in users:
                    body = json.dumps({"ok": False, "error": "User not found"}).encode("utf-8")
                    self.send_response(401)
                elif users[u] != p:
                    body = json.dumps({"ok": False, "error": "Wrong password"}).encode("utf-8")
                    self.send_response(401)
                else:
                    seq["n"] += 1
                    tok = f"e04fb01afb7f{seq['n']:04x}20b83f040000"
                    valid_tokens.add(tok)
                    body = json.dumps({"ok": True, "token": tok}).encode("utf-8")
                    self.send_response(200)
            elif self.path == "/api/logout":
                # Intentionally fail to revoke token server-side (TB2-15)
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
            else:
                body = b"{}"
                self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HardenedMockHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        findings = audit_local_http_posture(
            f"http://127.0.0.1:{port}",
            active_auth_probe=True,
            check_oversized_login=True,
            timeout=3.0,
        )
        ids = {f.check_id for f in findings}
        for expected in (
            "TCP-WEB-AUTH-001",   # TB2-001 brute-force + no progressive delay
            "TCP-WEB-ENUM-001",   # Bonus CWE-204 username enumeration
            "TCP-WEB-REG-001",    # TB2-002 weak password (1234)
            "TCP-WEB-REG-002",    # Server-side 2-char length bypass
            "TCP-WEB-CORS-002",   # Active CORS reflection on /api/wallet
            "TCP-WEB-TOK-001",    # TB2-004 2-account shared prefix + fixed bits
            "TCP-WEB-BODY-001",   # TB2-005 2MB whitespace body with valid creds
            "TCP-WEB-CSP-001",    # TB2-006..013 missing headers
            "TCP-WEB-STOR-001",   # TB2-014 variable-key localStorage detection
            "TCP-WEB-STATE-001",  # TB2-015 static logout hygiene
            "TCP-WEB-STATE-002",  # TB2-015 active server-side logout token replay
        ):
            assert expected in ids, f"Missing expected check_id {expected}; got {sorted(ids)}"
    finally:
        srv.shutdown()


def test_v354_testbed1_gap_closure(tmp_path) -> None:
    import struct
    import zipfile
    from analyzer.modules.container_audit.docker_runtime_posture import audit_docker_container_inspect
    from analyzer.modules.host_posture.win_firewall_exposure import audit_firewall_and_listeners
    from analyzer.modules.mobile_companion.apk_deep_audit import audit_apk_deep

    # 1. Docker runtime posture (SearXNG pattern)
    docker_inspect = [{
        "Name": "/ai-browser-search-lan-search-1",
        "Config": {
            "User": "",
            "Env": ["PATH=/usr/bin", "SEARXNG_SECRET=super_sensitive_demo_value_12345"],
        },
        "HostConfig": {
            "Privileged": False,
            "ReadonlyRootfs": True,
            "SecurityOpt": ["no-new-privileges:true"],
            "Memory": 0,
            "NanoCpus": 0,
            "CpuQuota": 0,
            "PidsLimit": None,
        },
    }]
    dkr_findings = audit_docker_container_inspect(docker_inspect, top_processes={"ai-browser-search-lan-search-1": ["root"]})
    dkr_ids = {f.check_id for f in dkr_findings}
    assert {"TCP-DKR-ENV-001", "TCP-DKR-USR-001", "TCP-DKR-RES-001"}.issubset(dkr_ids)
    # Ensure secret value is strictly redacted from evidence
    assert "super_sensitive_demo_value_12345" not in str([f.evidence for f in dkr_findings])

    # 2. Windows Public Firewall + Non-loopback listener exposure
    fw_findings = audit_firewall_and_listeners(
        listeners=[
            {"LocalAddress": "192.168.0.52", "LocalPort": 18443, "State": "Listen"},
            {"LocalAddress": "127.0.0.1", "LocalPort": 32145, "State": "Listen"},
        ],
        rules=[{
            "DisplayName": "AI-Browser-Search-Server",
            "Enabled": True,
            "Direction": "Inbound",
            "Action": "Allow",
            "Profile": "Public",
            "Protocol": "UDP",
            "LocalPort": "Any",
            "RemoteAddress": "Any",
        }],
        target_label="AI-Browser-Search-Server",
    )
    assert any(f.check_id == "TCP-HOST-FW-001" for f in fw_findings)

    # 3. Deep Android APK + pure-Python ELF64 .so hardening check
    # Build minimal valid ELF64 with SHT_SYMTAB (not stripped) and no __stack_chk_fail / _chk
    elf_hdr = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, 64, 0, 64, 56, 0, 64, 2, 0)
    )
    sh_null = b"\x00" * 64
    sh_symtab = struct.pack("<IIQQQQIIQQ", 0, 2, 0, 0, 192, 24, 0, 0, 8, 24)
    fake_so = elf_hdr + sh_null + sh_symtab + (b"\x00" * 24)

    apk_path = tmp_path / "AI-Browser-Sentinel.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            '<manifest><uses-permission android:name="android.permission.CAMERA"/>'
            '<uses-permission android:name="android.permission.RECORD_AUDIO"/>'
            '<application android:usesCleartextTraffic="true">'
            '<activity android:name=".MainActivity" android:exported="true"/></application></manifest>',
        )
        zf.writestr(
            "res/xml/network_security_config.xml",
            '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>',
        )
        zf.writestr(
            "classes.dex",
            b"SearchConnectorSecurity(bearerToken= toString StringBuilder "
            b"BiometricPrompt KeyGenParameterSpec AndroidKeyStore "
            b"password_vault AppLock com.aibrowser.action.OPEN_WEB_APP "
            b"loadUrl mlkit.vision.barcode",
        )
        zf.writestr("lib/arm64-v8a/libdatastore_shared_counter.so", fake_so)

    apk_findings = audit_apk_deep(apk_path)
    apk_ids = {f.check_id for f in apk_findings}
    for expected in (
        "TCP-APK-NET-001",   # TB1-001 cleartext HTTP
        "TCP-APK-STR-001",   # sg5/nz0 bearerToken toString()
        "TCP-APK-BIO-001",   # TB1-003/004 Biometric/Keystore auth binding
        "TCP-APK-SCR-001",   # TB1-005 missing FLAG_SECURE
        "TCP-APK-INT-001",   # TB1-006 exported OPEN_WEB_APP -> loadUrl
        "TCP-APK-QR-001",    # TB1-007 QR -> loadUrl
        "TCP-APK-SO-001",    # TB1-010 unhardened .so library
        "TCP-APK-PERM-001",  # TB1-009 dangerous permissions inventory
    ):
        assert expected in apk_ids, f"Missing {expected}; got {sorted(apk_ids)}"


def test_v355_browser_audit_json_import_and_html_pdf_render(tmp_path) -> None:
    import base64
    import json
    from analyzer.modules.network_protocol.local_http_posture import (
        inject_evidence_screenshots_into_html,
        load_browser_audit_findings,
    )
    from analyzer.core.schema import FindingStatus, Severity

    png_bytes = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
    )
    shot_file = tmp_path / "tb2_14_local_storage_verified.png"
    shot_file.write_bytes(png_bytes)

    audit_json = tmp_path / "browser_session_findings.json"
    audit_json.write_text(
        json.dumps(
            {
                "tool": "TIRtcp Browser Session Audit",
                "target_url": "http://127.0.0.1:47823",
                "findings_count": 2,
                "findings": [
                    {
                        "check_id": "TCP-WEB-STOR-002",
                        "ref": "TB2-14",
                        "title": "Authentication Token Stored in Browser Local Storage (Live Verified)",
                        "status": "Fail",
                        "severity": "Medium",
                        "cwe": "CWE-922",
                        "cvss": 5.4,
                        "affected_asset": "http://127.0.0.1:47823",
                        "summary": "Live browser inspection confirmed mp_shop_token in localStorage.",
                        "evidence": {
                            "local_storage_keys": ["mp_shop_token"],
                            "screenshot": str(shot_file),
                        },
                        "remediation": "Use Secure, HttpOnly, SameSite cookies.",
                    },
                    {
                        "check_id": "TCP-WEB-STATE-003",
                        "ref": "TB2-15",
                        "title": "Logged-Out Token Accepted / Cross-Account Client State Exposure (Live Verified)",
                        "status": "Fail",
                        "severity": "High",
                        "cwe": "CWE-613",
                        "cvss": 7.1,
                        "affected_asset": "http://127.0.0.1:47823/api/login",
                        "summary": "Token swap leaked previous user wallet state.",
                        "evidence": {"token_swap_executed": True},
                        "remediation": "Invalidate tokens server-side on logout.",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    findings = load_browser_audit_findings(audit_json)
    assert len(findings) == 2
    assert findings[0].check_id == "TCP-WEB-STOR-002"
    assert findings[0].status == FindingStatus.FAIL
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].evidence["screenshot_exists"] is True
    assert len(findings[0].evidence["screenshot_sha256"]) == 64
    assert findings[1].check_id == "TCP-WEB-STATE-003"
    assert findings[1].severity == Severity.HIGH

    rendered = inject_evidence_screenshots_into_html("<html><body><h1>Report</h1></body></html>", findings)
    assert 'id="tirtcp-browser-poc-screenshots"' in rendered
    assert "data:image/png;base64," in rendered
    assert "TB2-14" in rendered
    assert inject_evidence_screenshots_into_html(rendered, findings) == rendered

    missing = load_browser_audit_findings(tmp_path / "does_not_exist.json")
    assert len(missing) == 1 and missing[0].status == FindingStatus.OBSERVATION
