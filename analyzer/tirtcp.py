from __future__ import annotations
from analyzer.modules.tirnet.controller import run_tirnet_assessment
from analyzer.modules.tirnet.integrated_runner import run_integrated_tirnet_tirad
from analyzer.modules.tirad.controller import run_tirad_assessment

#!/usr/bin/env python3
"""
TIRtcp — Thick Client Penetration Testing & Compliance Scanner
Unified CLI Orchestrator (Phases 1–4)

Architecture:
  - Phase 1: Static Binary Hardening, Code Signatures, Secrets/DB/PDB/Log Leaks, Hybrid SCA, Host ACLs
  - Phase 2: Non-HTTP TLS Probing & Offline PCAP Wire-Protocol Analysis
  - Phase 3: Electron Fuses/ASAR Audit, Static IAT + Procmon DLL Hijack Parser, Offline IPC/COM/URI Audit
  - Phase 4: Authorization-Gated Post-Logout Memory Hygiene Inspection

Usage examples:
  # 1. Standard static & local folder audit (General / DPDP / CWE / ASVS profile)
  python -m analyzer.tirtcp --target "C:\\Program Files\\ClientApp" --engagement-id ENG-2026-01

  # 2. BFSI / Payment thick-client audit (+ PCI DSS v4.0.1 & RBI DPSC) with PCAP & TLS endpoints
  python -m analyzer.tirtcp --target ./ClientApp --compliance bfsi --engagement-id ENG-2026-02 \
      --pcap ./capture.pcap --endpoints api.bank.local:8443

  # 3. Full offline engagement bundle (Windows collector JSON + Procmon CSV + gated memory dump)
  python -m analyzer.tirtcp --target ./ClientApp --evidence ./host_evidence.json \
      --procmon-csv ./procmon.csv --memory-dump ./post_logout.dmp \
      --canary-markers "CanaryPass#2026" --authorized --engagement-id ENG-2026-03
"""


import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.attack_and_inventory_enricher import build_six_surface_inventory, enrich_findings_with_attck
from analyzer.core.report_appendix_builder import filter_confirmed_findings, render_surface_inventory_html


from analyzer.core.context import ScanContext
from analyzer.modules.static_audit.payload_unpacker import unpack_embedded_payloads
from analyzer.core.scope import NetworkScope
from analyzer.core.schema import (
    Confidence,
    Finding,
    FindingStatus,
    ScanReport,
    Severity,
)
from analyzer.modules.host_offline.acl_installer import scan_filesystem_acls
from analyzer.modules.host_offline.dll_hijack_parser import parse_procmon_csv
from analyzer.modules.host_offline.ipc_uri_audit import audit_ipc_and_handlers
from analyzer.modules.host_offline.state_diff_audit import analyze_state_diff
from analyzer.modules.host_offline.trust_firewall_audit import audit_trust_and_firewall
from analyzer.modules.host_offline.container_audit import audit_containers, scan_image_layers
from analyzer.modules.static_audit.qr_pairing_web_audit import analyze_qr_token_samples, audit_qr_pairing_and_web_surface
from analyzer.modules.static_audit.companion_mobile_audit import audit_companion_mobile
from analyzer.modules.network.http_header_audit import audit_http_headers_and_cookies
from analyzer.modules.network.local_http_prober import probe_local_http_surface, wait_for_localhost_listeners
from analyzer.modules.static_audit.licensing_and_residue_audit import audit_licensing_and_residue
from analyzer.modules.static_audit.embedded_api_audit import audit_embedded_api_surface
from analyzer.modules.static_audit.ai_code_risk_audit import audit_ai_code_risks
from analyzer.modules.static_audit.qt_rcc_audit import audit_qt_compiled_resources
from analyzer.modules.host_offline.ipc_pipe_prober import audit_named_pipes_and_ipc
from analyzer.modules.static_audit.mcp_agent_audit import audit_mcp_and_agent_surface
from analyzer.modules.static_audit.deep_provenance_audit import audit_deep_provenance_and_asar

from analyzer.modules.static_audit.local_storage_token_audit import audit_electron_cef_and_credman


from analyzer.modules.network_protocol.pcap_analyzer import analyze_pcap_capture
from analyzer.modules.network_protocol.tls_inspector import inspect_tls_endpoints
from analyzer.modules.runtime_gated.memory_retention import analyze_post_logout_memory
from analyzer.modules.runtime_memory.frida_trace_audit import analyze_runtime_hooks
from analyzer.modules.static_audit.binary_hardening import scan_binary_hardening
from analyzer.modules.static_audit.crypto_antitamper_audit import audit_crypto_and_antitamper
from analyzer.modules.static_audit.electron_unpack import scan_electron_app
from analyzer.modules.static_audit.sca_fingerprint import scan_dependencies_and_native_libs
from analyzer.modules.static_audit.secrets_db_audit import scan_secrets_db_and_debug
from analyzer.modules.static_audit.signature_audit import scan_code_signatures
from analyzer.modules.static_audit.managed_bytecode_audit import scan_managed_bytecode
from analyzer.modules.static_audit.pe_profile import scan_pe_profiles
from analyzer.modules.static_audit.string_intel import scan_string_intel
from analyzer.modules.static_audit.dotnet_intel import scan_dotnet_intel
from analyzer.modules.static_audit.dotnet_bundle import extract_bundle
from analyzer.core.coverage import build_coverage_finding
from analyzer.core.pdf_exporter import export_html_to_pdf
from analyzer.core.sbom_exporter import export_cyclonedx_sbom
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from analyzer.modules.static_audit.browser_profile_audit import scan_browser_artifacts
try:
    from analyzer.modules.static_audit.decompile_semgrep_audit import scan_decompiled_code
except ImportError:
    def scan_decompiled_code(*args, **kwargs):
        return []

try:
    from analyzer.modules.static_audit.offline_vuln_db import scan_offline_vulnerabilities
except ImportError:
    def scan_offline_vulnerabilities(*args, **kwargs):
        return []


def parse_args(baseline_report: Optional[Path] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="tirtcp",
        description="TIRtcp: Thick Client Security & Compliance Assessment Orchestrator (Phases 1–4)",
    )
    parser.add_argument(
    "--runtime-hooks",
    type=Path,
    default=None,
    help="Path to runtime_hooks.json generated by scripts/frida_hook_harness.py (requires --authorized).",
    )
    # Core Target & Governance Arguments
    parser.add_argument(
        "--target",
        type=Path,
        default=None,
        help="Path to thick-client installation directory, executable, DLL, or installer.",
    )
    parser.add_argument(
        "--compliance",
        choices=["general", "bfsi"],
        default="general",
        help=(
            "Compliance scope: 'general' (CWE, ASVS, MASVS, DPDP, CERT-In informational) "
            "or 'bfsi' (+ PCI DSS v4.0.1 & RBI DPSC)."
        ),
    )
    parser.add_argument(
        "--engagement-id",
        type=str,
        default="UNASSIGNED-ENGAGEMENT",
        help="Engagement or audit reference ID logged in report headers and SARIF invocations.",
    )
    parser.add_argument(
        "--operator",
        type=str,
        default=None,
        help="Optional operator identifier for authorization audit logs.",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Explicit authorization flag required to unlock Phase 4 runtime/memory modules.",
    )
    parser.add_argument(
        "--scope-file",
        type=Path,
        default=None,
        help="Allow-list file of approved hostnames, wildcard domains, or CIDRs for active TLS probing.",
    )
    parser.add_argument(
        "--no-group",
        action="store_true",
        help="Disable finding deduplication/grouping (emit one card per file/occurrence).",
    )
    # Phase 2: Network & Protocol Inputs
    parser.add_argument(
        "--pcap",
        type=Path,
        default=None,
        help="Optional path to offline PCAP/PCAPNG capture for wire-protocol & cleartext inspection.",
    )
    parser.add_argument(
        "--endpoints",
        nargs="*",
        default=[],
        help="Optional explicit host:port endpoints for non-HTTP TLS probing (e.g., broker.corp:8443).",
    )

    # Phase 3: Offline Host Collector & Procmon Inputs
    parser.add_argument(
        "--evidence",
        type=Path,
        default=None,
        help="Optional path to offline host_evidence.json produced by collector/collect_host.py.",
    )
    parser.add_argument(
        "--procmon-csv",
        type=Path,
        default=None,
        help="Optional path to exported Process Monitor (Procmon) CSV trace for DLL hijacking checks.",
    )
   
    # Phase 4: Gated Post-Logout Memory Hygiene Inputs
    parser.add_argument(
        "--memory-dump",
        type=Path,
        default=None,
        help="Optional path to post-logout diagnostic memory dump (.dmp) (requires --authorized).",
    )
    parser.add_argument(
        "--canary-markers",
        nargs="*",
        default=[],
        help="Synthetic QA credentials/tokens used during test login to verify post-logout memory zeroization.",
    )

    # Governance / automation switches
    parser.add_argument(
        "--live-host",
        action="store_true",
        help="Target path is the real installation on THIS host, so local ACLs are meaningful. Without it (or "
        "--evidence) ACL checks are skipped: ACLs of a copied folder say nothing about the assessed machine.",
    )
    parser.add_argument(
        "--no-active-probe",
        action="store_true",
        help="Do not open network connections (skips TLS probing of discovered/explicit endpoints).",
    )
    parser.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="CI gate: exit with code 2 if any Fail/Retention finding is at or above this severity.",
    )

    # Configuration & Output Paths
    parser.add_argument(
        "--compliance-map",
        type=Path,
        default=Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent)) / "config" / "compliance_map.yaml",
        help="Path to versioned compliance_map.yaml.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("./reports"),
        help="Output directory for HTML, JSON, and SARIF reports (default: ./reports).",
    )
    parser.add_argument(
        "--baseline-report",
        type=Path,
        default=None,
        help="Optional prior TIRtcp JSON report for retest baseline diffing.",
    )
    parser.add_argument(
        "--semgrep-rules",
        type=Path,
        default=None,
        help="Optional custom Semgrep rules path for decompiled C#/Java source analysis.",
    )
    parser.add_argument(
        "--state-diff",
        type=Path,
        default=None,
        help="Optional path to state_diff.json produced by scripts/dynamic_capture.ps1.",
    )
    parser.add_argument(
        "--docker-inspect",
        type=Path,
        default=None,
        help="Path to 'docker inspect <container>' JSON output for container security auditing.",
    )
    parser.add_argument(
        "--companion-apk",
        type=Path,
        default=None,
        help="Path to companion Android .apk file (e.g., QR pairing mobile client) for cross-client auditing.",
    )
    parser.add_argument(
        "--image-tar",
        type=Path,
        default=None,
        help="Path to 'docker save' .tar image archive for multi-layer secret and package scanning.",
    )
    parser.add_argument(
        "--qr-samples",
        type=Path,
        default=None,
        help="Path to newline-delimited or JSON list of captured QR/pairing tokens for entropy analysis.",
    )
    parser.add_argument(
        "--min-coverage",
        type=float,
        default=0.0,
        help="Minimum required 6-surface attack inventory coverage percentage (0-100) before client export.",
    )
    parser.add_argument(
        "--confirmed-only",
        action="store_true",
        help="Filter out unverified heuristic Observations/Tooling Gaps so only Confirmed findings appear in client reports.",
    )
    parser.add_argument(
        "--signoff-gaps",
        action="store_true",
        help="Explicit analyst sign-off allowing report export when Blocked/Not-tested surfaces remain.",
    )
    parser.add_argument(
        "--retest-baseline",
        type=Path,
        help="Path to prior baseline JSON report to compute Fixed vs Still Vulnerable vs Regressed diff.",
    )
    parser.add_argument(
        "--launch-target",
        action="store_true",
        help="Launch target executable in background (requires --authorized), wait for its local server port to bind, and probe it.",
    )
    parser.add_argument(
        "--startup-timeout",
        type=int,
        default=20,
        help="Seconds to wait for a launched target to unpack and bind its local HTTP port (default: 20).",
    )
    parser.add_argument(
        "--local-url",
        action="append",
        default=[],
        help="Local HTTP base URL exposed by target (e.g., http://127.0.0.1:8080) for authorized header/API probing.",
    )
    parser.add_argument(
        "--mitm-log",
        type=Path,
        default=None,
        help="Path to captured MITM JSONL/JSON HTTP trace for response header & cookie auditing.",
    )
    parser.add_argument(
        "--sbom",
        action="store_true",
        help="Export a CycloneDX 1.5 JSON SBOM alongside HTML/JSON/SARIF reports.",
    )
    parser.add_argument(
        "--pdf",
        action="store_true",
        help="Also export a PDF report alongside HTML/JSON/SARIF (requires WeasyPrint).",
    )
    parser.add_argument("--assessment-mode", choices=["unauth", "auth", "active-validate"], default="unauth", help="TIRnet/TIRad assessment mode (defaults to read-only unauth)")
    parser.add_argument("--tirnet-profile", type=str, default=None, help="Named TIRnet/TIRad profile from config/tirnet_profiles.yaml")
    parser.add_argument("--tirnet-subnet", action="append", default=[], help="Internal CIDR subnet or host target for TIRnet assessment (repeatable)")
    parser.add_argument("--tirnet-allowlist", action="append", default=[], help="Authorized CIDR allowlist guardrail for TIRnet live sweeps (repeatable)")
    parser.add_argument("--tirnet-snapshot-json", type=Path, default=None, help="Offline TIRnet infrastructure snapshot JSON")
    parser.add_argument("--tirnet-workers", type=int, default=16, help="Concurrency worker count for TIRnet sweeps")
    parser.add_argument("--tirnet-timeout", type=float, default=2.0, help="Per-socket timeout in seconds for TIRnet/TIRad")
    parser.add_argument("--tirnet-resume", action="store_true", help="Resume TIRnet sweep skipping completed hosts in checkpoint")
    parser.add_argument("--tirnet-triage-json", type=Path, default=None, help="Optional false-positive / accepted-risk triage JSON file")
    parser.add_argument("--tirnet-previous-json", type=Path, default=None, help="Optional previous tirnet_tirad_report.json for remediation retest diff")
    parser.add_argument("--tirad-dc", type=str, default=None, help="Domain Controller hostname/IP for TIRad LDAP/LDAPS assessment")
    parser.add_argument("--tirad-domain", type=str, default=None, help="Active Directory domain DNS name for TIRad")
    parser.add_argument("--tirad-offline-bundle", type=Path, default=None, help="Offline sanitized AD snapshot JSON or folder")
    parser.add_argument("--policy-gate", type=str, default=None, help="Named Policy-as-Code gate from config/tirnet_policy_gate.yaml (baseline_audit, strict_production, bfsi_regulated)")
    parser.add_argument("--seal-evidence", action="store_true", help="Generate cryptographic SHA-256/HMAC SEAL_MANIFEST.json over TIRnet/TIRad output folder")
    parser.add_argument("--seal-key", type=str, default=None, help="Optional HMAC-SHA256 secret key for engagement evidence sealing")
    parser.add_argument("--webhook-url", type=str, default=None, help="Optional HTTP/HTTPS SIEM/SOAR webhook URL for threshold-gated alerts")
    parser.add_argument("--webhook-min-severity", choices=["critical", "high", "medium", "low"], default="high", help="Minimum severity for webhook notifications (default: high)")
    parser.add_argument("--serve-ui", action="store_true", help="Launch local loopback-only TIRtcp Web Workbench after run")
    parser.add_argument("--ui-port", type=int, default=8765, help="Port for local Web Workbench (default: 8765)")
    parser.add_argument("--ui-token", type=str, default=None, help="Optional Bearer token protecting local Web Workbench REST API")
    parser.add_argument("--history-db", type=Path, default=None, help="SQLite engagement history database path for trend tracking and deltas")
    parser.add_argument("--ai-triage", action="store_true", help="Enable offline local Ollama executive triage & remediation narrative")
    parser.add_argument("--ollama-url", type=str, default="http://127.0.0.1:11434", help="Loopback Ollama API base URL (default: http://127.0.0.1:11434)")
    parser.add_argument("--ollama-model", type=str, default="llama3.1:8b", help="Local Ollama model name for offline triage")
    parser.add_argument("--tirad-sysvol-dir", type=Path, default=None, help="Offline SYSVOL/GPO directory for GptTmpl.inf and GPP cpassword analysis")
    parser.add_argument("--compare-unauth-json", type=Path, default=None, help="Optional prior unauthenticated tirnet_tirad_report.json for Auth-vs-Unauth diff")
    parser.add_argument("--browser-audit-json", type=Path, default=None, help="Optional browser_session_findings.json from scripts/browser_session_audit.py")
    parser.add_argument("--local-probe-url", type=str, default=None, help="Authorized local HTTP URL or auto for posture probing")
    parser.add_argument("--active-auth-probe", action="store_true", help="Enable authorized active auth/token checks on local HTTP target")
    parser.add_argument("--check-oversized-login", action="store_true", help="Check oversized login payload handling on local HTTP target")
    parser.add_argument("--evidence-max-age-days", type=int, default=30, help="Maximum evidence age in days before M21 flags evidence as stale (default: 30)")
    parser.add_argument("--evidence-repo", type=Path, default=None, help="Optional centralized M22 evidence repository directory")
    parser.add_argument("--export-evidence-zip", action="store_true", help="Export M22 self-contained evidence intelligence ZIP bundle")
    parser.add_argument("--risk-config", type=Path, default=None, help="Optional YAML config overriding M24 advanced risk scoring weights")
    parser.add_argument("--compensating-controls", action="append", default=[], help="Compensating controls applied to environment (e.g., mfa_enforced, network_segmentation)")
    parser.add_argument("--strict-suppression", action="store_true", help="Enforce strict M23 assessor identity and justification on all suppression rules")
    parser.add_argument("--entra-snapshot-json", type=Path, default=None, help="Optional Entra ID / Hybrid Identity JSON snapshot for M26 audit")
    parser.add_argument("--segmentation-json", type=Path, default=None, help="Optional Network Segmentation zone/firewall JSON snapshot for M30 audit")
    parser.add_argument("--client-id", type=str, default="default", help="Client/tenant identifier for multi-client engagement isolation (M34)")
    parser.add_argument("--threat-intel-json", type=Path, default=None, help="Optional offline Threat Intelligence JSON feed for KEV/IOC enrichment (M40)")
    parser.add_argument("--worker-result", action="append", default=[], help="Distributed worker JSON finding bundle(s) to aggregate (M39)")
    parser.add_argument("--ticket-export", choices=["jira", "servicenow", "github"], default=None, help="Export qualifying Fail findings as Jira/ServiceNow/GitHub ticket JSON (M41)")
    parser.add_argument("--verify-seal", type=Path, default=None, help="Verify cryptographic SEAL_MANIFEST.json integrity in the given output directory and exit")
    parser.add_argument("--backup-db", type=Path, default=None, help="Create an integrity-checked SQLite backup of the specified DB and exit (M43)")
    parser.add_argument("--backup-dir", type=Path, default=Path("backups"), help="Destination directory for --backup-db (default: backups)")
    parser.add_argument("--restore-db", type=Path, default=None, help="Restore an integrity-verified backup DB into --history-db and exit (M43)")
    parser.add_argument("--self-security-check", action="store_true", help="Run TIRtcp self-security posture & AST audit and exit (M44)")
    parser.add_argument("--platform-sbom", type=Path, default=None, help="Export TIRtcp CycloneDX 1.5 dependency SBOM JSON and exit (M44)")
    args = parser.parse_args()
    standalone_mode = any([
        args.verify_seal is not None,
        args.backup_db is not None,
        args.restore_db is not None,
        bool(args.self_security_check),
        args.platform_sbom is not None,
    ])
    if args.target is None and not standalone_mode:
        parser.error("one of the arguments --target or a standalone maintenance flag (--verify-seal, --backup-db, --restore-db, --self-security-check, --platform-sbom) is required")
    return args


def _run_stage(
    stage_label: str,
    check_id: str,
    target_asset: str,
    runner: Callable[[], List[Finding]],
    report: ScanReport,
) -> None:
    """Execute a scan module safely, converting unexpected runtime exceptions into Tooling Gap findings."""
    print(f"  -> {stage_label}...")
    try:
        results = runner()
        for finding in results:
            report.add_finding(finding)
    except Exception as exc:
        print(f"     [!] Warning in {stage_label}: {exc}", file=sys.stderr)
        report.add_finding(
            Finding(
                check_id=check_id,
                title=f"Module Execution Error ({stage_label})",
                category="Orchestrator Telemetry",
                status=FindingStatus.TOOLING_GAP,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_asset=target_asset,
                summary=f"Stage '{stage_label}' encountered an unexpected error and was isolated: {exc}",
                evidence={"exception_type": type(exc).__name__, "error": str(exc)},
            )
        )

def _run_stages_parallel(
    stages: List[tuple[str, str, str, Callable[[], List[Finding]]]],
    report: ScanReport,
    timeout_sec: int = 120,
    max_workers: int = 4,
) -> None:
    """Execute independent static stages concurrently while preserving deterministic report ordering."""
    for label, _, _, _ in stages:
        print(f"  -> {label}...")

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_entries = [
            (label, check_id, asset, pool.submit(runner))
            for label, check_id, asset, runner in stages
        ]
        for label, check_id, asset, fut in future_entries:
            try:
                results = fut.result(timeout=timeout_sec)
                for finding in results:
                    report.add_finding(finding)
            except FuturesTimeoutError:
                print(f"     [!] Timeout in {label} after {timeout_sec}s", file=sys.stderr)
                report.add_finding(
                    Finding(
                        check_id=check_id,
                        title=f"Module Execution Timeout ({label})",
                        category="Orchestrator Telemetry",
                        status=FindingStatus.TOOLING_GAP,
                        severity=Severity.INFO,
                        confidence=Confidence.LOW,
                        affected_asset=asset,
                        summary=f"Stage '{label}' exceeded {timeout_sec}s timeout and was isolated.",
                        evidence={"timeout_seconds": timeout_sec},
                    )
                )
            except Exception as exc:
                print(f"     [!] Warning in {label}: {exc}", file=sys.stderr)
                report.add_finding(
                    Finding(
                        check_id=check_id,
                        title=f"Module Execution Error ({label})",
                        category="Orchestrator Telemetry",
                        status=FindingStatus.TOOLING_GAP,
                        severity=Severity.INFO,
                        confidence=Confidence.LOW,
                        affected_asset=asset,
                        summary=f"Stage '{label}' encountered an unexpected error and was isolated: {exc}",
                        evidence={"exception_type": type(exc).__name__, "error": str(exc)},
                    )
                )
        phase1_stages = [
        (
            "Binary exploit mitigations (PE/ELF/Mach-O)",
            "TCP-BIN-001",
            str(args.target),
            lambda: scan_binary_hardening(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Native crypto S-box, weak PRNG & trust-API audit",
            "TCP-BIN-001",
            str(args.target),
            lambda: audit_crypto_and_antitamper(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Tech-stack (Go/Node/PyInstaller), local web bind & QR pairing audit",
            "TCP-PAIR-001",
            str(args.target),
            lambda: audit_qr_pairing_and_web_surface(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "HTTP security headers, cookie flags & banner leak audit",
            "TCP-HDR-001",
            str(args.mitm_log or args.target),
            lambda: audit_http_headers_and_cookies(args.target, mapper, ctx=scan_ctx, mitm_log_path=args.mitm_log),
        ),
        (
            "Client-side licensing, autosave residue & release debug probe audit",
            "TCP-LIC-001",
            str(args.target),
            lambda: audit_licensing_and_residue(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Embedded API routes, body limits & auth policy audit",
            "TCP-API-001",
            str(args.target),
            lambda: audit_embedded_api_surface(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "AI-generated code & modern anti-pattern risk audit",
            "TCP-AI-001",
            str(args.target),
            lambda: audit_ai_code_risks(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Qt compiled resource (.rcc) & QML scripting audit",
            "TCP-QT-001",
            str(args.target),
            lambda: audit_qt_compiled_resources(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Windows Named Pipe & local IPC surface audit",
            "TCP-IPC-002",
            str(args.target),
            lambda: audit_named_pipes_and_ipc(args.target, mapper, ctx=scan_ctx, live_host=getattr(args, "live_host", False), procmon_csv=getattr(args, "procmon_csv", None)),
        ),
        (
            "AI-agent MCP host & deeplink URI surface audit",
            "TCP-MCP-001",
            str(args.target),
            lambda: audit_mcp_and_agent_surface(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Electron/CEF session storage & Credential Manager audit",
            "TCP-STOR-001",
            str(args.target),
            lambda: audit_electron_cef_and_credman(args.target, mapper, ctx=scan_ctx, live_host=getattr(args, "live_host", False)),
        ),
        (
            "Deep PKCS#7 provenance & Electron ASAR integrity audit",
            "TCP-PROV-001",
            str(args.target),
            lambda: audit_deep_provenance_and_asar(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Windows host security posture audit (UAC, Firewall, Defender, PS policy)",
            "TCP-WIN-001",
            str(args.target),
            lambda: audit_windows_security_posture(args.target, mapper, live_host=getattr(args, "live_host", False), host_posture_json=getattr(args, "host_posture", None)),
        ),
        (
            "Expanded SAST memory, registry & temp-file audit (with line/offset traceability)",
            "TCP-SAST-001",
            str(args.target),
            lambda: audit_expanded_sast(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Expanded DAST child-process, registry & crash telemetry audit",
            "TCP-DAST-001",
            str(args.target),
            lambda: audit_expanded_dast_telemetry(args.target, mapper, procmon_csv=getattr(args, "procmon_csv", None)),
        ),
        (
            "DNS tunneling & proxy credential anomaly audit",
            "TCP-NET-DNS-001",
            str(args.target),
            lambda: audit_dns_and_network_anomalies(args.target, mapper, pcap_path=getattr(args, "pcap", None)),
        ),
        (
            "Docker container runtime posture audit (env secrets, root user, resource limits)",
            "TCP-DKR-ENV-001",
            str(getattr(args, "docker_container", None) or getattr(args, "docker_inspect_json", None) or "docker"),
            lambda: collect_and_audit_docker_runtime(
                container_filter=getattr(args, "docker_container", None),
                inspect_json_path=getattr(args, "docker_inspect_json", None),
            ) if (getattr(args, "docker_container", None) or getattr(args, "docker_inspect_json", None)) else [],
        ),
        (
            "Windows public firewall & non-loopback listener exposure audit",
            "TCP-HOST-FW-001",
            str(args.target),
            lambda: collect_and_audit_windows_firewall(
                Path(args.target).stem,
                snapshot_json_path=getattr(args, "firewall_snapshot_json", None),
            ) if (getattr(args, "firewall_snapshot_json", None) or getattr(args, "live_host", False)) else [],
        ),
        (
            "Deep Android companion APK static & native .so hardening audit",
            "TCP-APK-NET-001",
            str(getattr(args, "apk_target", None) or args.target),
            lambda: audit_apk_deep(getattr(args, "apk_target", None) or Path(args.target))
            if (getattr(args, "apk_target", None) or str(args.target).lower().endswith(".apk")) else [],
        ),
        (
            "Playwright live browser session & storage audit import",
            "TCP-WEB-STOR-002",
            str(getattr(args, "browser_audit_json", None) or args.target),
            lambda: load_browser_audit_findings(args.browser_audit_json)
            if getattr(args, "browser_audit_json", None) else [],
        ),
        (
            "TIRnet / TIRad integrated assessment, compliance mapping & Executive/Technical reporting",
            "TIRNET-DISC-001",
            ",".join(getattr(args, "tirnet_subnet", None) or []) or str(getattr(args, "tirad_domain", None) or getattr(args, "tirad_offline_bundle", None)
        or getattr(args, "tirad_sysvol_dir", None) or "tirnet_tirad"),
            lambda: run_integrated_tirnet_tirad(
                engagement_id=getattr(args, "engagement_id", "TIRNET-ENG"),
                out_dir=Path(getattr(args, "output", "reports")),
                assessment_mode=getattr(args, "assessment_mode", "unauth"),
                target_specs=getattr(args, "tirnet_subnet", None) or [],
                tirnet_snapshot_json=getattr(args, "tirnet_snapshot_json", None),
                dc_host=getattr(args, "tirad_dc", None),
                domain=getattr(args, "tirad_domain", None),
                tirad_offline_bundle=getattr(args, "tirad_offline_bundle", None),
            tirad_sysvol_dir=getattr(args, "tirad_sysvol_dir", None),
                compare_unauth_json=getattr(args, "compare_unauth_json", None),
                profile_name=getattr(args, "tirnet_profile", None),
                allowlist_cidrs=getattr(args, "tirnet_allowlist", None) or None,
                resume_checkpoint=bool(getattr(args, "tirnet_resume", False)),
                triage_json=getattr(args, "tirnet_triage_json", None),
                previous_report_json=getattr(args, "tirnet_previous_json", None),
            enable_ai_triage=bool(getattr(args, "ai_triage", False)),
            ollama_url=str(getattr(args, "ollama_url", "http://127.0.0.1:11434") or "http://127.0.0.1:11434"),
            ollama_model=str(getattr(args, "ollama_model", "llama3.1:8b") or "llama3.1:8b"),
            history_db_path=getattr(args, "history_db", None),
            webhook_url=getattr(args, "webhook_url", None),
            webhook_min_severity=str(getattr(args, "webhook_min_severity", "high") or "high"),
            policy_gate_name=getattr(args, "policy_gate", None),
            seal_evidence=bool(getattr(args, "seal_evidence", False)),
            seal_hmac_key=getattr(args, "seal_key", None),
                evidence_max_age_days=int(getattr(args, "evidence_max_age_days", 30)),
                evidence_repo_dir=getattr(args, "evidence_repo", None),
                export_evidence_zip=bool(getattr(args, "export_evidence_zip", False)),
                risk_config_path=getattr(args, "risk_config", None),
                compensating_controls=getattr(args, "compensating_controls", None) or None,
                strict_suppression=bool(getattr(args, "strict_suppression", False)),
                client_id=str(getattr(args, "client_id", "default") or "default"),
                operator=str(getattr(args, "operator", None) or "tirtcp"),
                threat_intel_json=getattr(args, "threat_intel_json", None),
                worker_result_paths=[Path(p) for p in (getattr(args, "worker_result", None) or [])],
                ticket_provider=getattr(args, "ticket_export", None),
                timeout=float(getattr(args, "tirnet_timeout", 2.0)),
                max_workers=int(getattr(args, "tirnet_workers", 16)),
            )[1] if (
                getattr(args, "tirnet_subnet", None)
                or getattr(args, "tirnet_snapshot_json", None)
                or getattr(args, "tirad_dc", None)
                or getattr(args, "tirad_offline_bundle", None)
            ) else [],
        ),
        (
            "Authorized local HTTP security header, CORS & payload posture probe",
            "TCP-WEB-CSP-001",
            getattr(args, "local_probe_url", None) or str(args.target),
            lambda: (
                (lambda _u: audit_local_http_posture(
                    _u,
                    active_auth_probe=getattr(args, "active_auth_probe", False),
                    check_oversized_login=getattr(args, "check_oversized_login", False),
                ) if _u else [])(
                    (
                        f"http://127.0.0.1:{discover_process_tcp_ports(Path(args.target).stem)[0]}"
                        if str(getattr(args, "local_probe_url", "") or "").lower() == "auto"
                        and discover_process_tcp_ports(Path(args.target).stem)
                        else (None if str(getattr(args, "local_probe_url", "") or "").lower() == "auto" else getattr(args, "local_probe_url", None))
                    )
                )
            ),
        ),
        (
            "Companion mobile APK transport, pinning & secret audit",
            "TCP-PAIR-001",
            str(args.companion_apk or args.target),
            lambda: audit_companion_mobile(args.target, mapper, ctx=scan_ctx, explicit_apk=args.companion_apk),
        ),
        (
            "Docker & container isolation audit (Dockerfile / Compose / Inspect)",
            "TCP-CONT-001",
            str(args.docker_inspect or args.target),
            lambda: audit_containers(args.target, mapper, ctx=scan_ctx, docker_inspect_path=args.docker_inspect, host_evidence=host_evidence if args.evidence else None),
        ),
        (
            "Docker image multi-layer secret & package scan",
            "TCP-CONT-001",
            str(args.image_tar or args.target),
            lambda: scan_image_layers(args.image_tar, mapper) if args.image_tar else [],
        ),
        (
            "QR / pairing token Shannon entropy & predictability check",
            "TCP-PAIR-001",
            str(args.qr_samples or args.target),
            lambda: analyze_qr_token_samples(
                (json.loads(args.qr_samples.read_text(encoding="utf-8")) if args.qr_samples.suffix.lower() == ".json" else args.qr_samples.read_text(encoding="utf-8").splitlines()),
                mapper,
                str(args.qr_samples),
            ) if (args.qr_samples and args.qr_samples.exists()) else [],
        ),
        (
            "Digital signature, timestamp & revocation verification",
            "TCP-BIN-002",
            str(args.target),
            lambda: scan_code_signatures(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Embedded DB strings, hardcoded secrets, PDB debug & PII log leaks",
            "TCP-SEC-001",
            str(args.target),
            lambda: scan_secrets_db_and_debug(args.target, mapper, ctx=scan_ctx),
        ),
        (
            "Hybrid SCA (Syft/Trivy/Grype + native C/C++ DLL fingerprinting)",
            "TCP-SCA-001",
            str(args.target),
            lambda: scan_dependencies_and_native_libs(args.target, mapper),
        ),
        (
            "Offline OSV / CISA KEV / EPSS package vulnerability matching",
            "TCP-SCA-001",
            str(args.target),
            lambda: scan_offline_vulnerabilities(scan_ctx, mapper),
        ),
    ]
    _run_stages_parallel(phase1_stages, report, timeout_sec=args.stage_timeout)

def _validate_inputs(args: argparse.Namespace) -> Optional[Dict[str, Any]]:
    """Validate CLI file paths and load optional host_evidence.json before running modules."""
    if not args.target.exists():
        raise FileNotFoundError(f"Target path does not exist: {args.target}")

    if not args.compliance_map.exists():
        raise FileNotFoundError(f"Compliance map not found: {args.compliance_map}")

    if args.pcap is not None and not args.pcap.exists():
        raise FileNotFoundError(f"PCAP file not found: {args.pcap}")

    if args.procmon_csv is not None and not args.procmon_csv.exists():
        raise FileNotFoundError(f"Procmon CSV file not found: {args.procmon_csv}")

    host_evidence: Optional[Dict[str, Any]] = None
    if args.evidence is not None:
        if not args.evidence.exists():
            raise FileNotFoundError(f"Host evidence JSON not found: {args.evidence}")
        try:
            host_evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in {args.evidence}: {exc}") from exc

    return host_evidence


def main() -> int:
    args = parse_args()

    if getattr(args, "verify_seal", None) is not None:
        from analyzer.core.workspace_seal import verify_sealed_directory

        ok, detail = verify_sealed_directory(args.verify_seal, hmac_key=getattr(args, "seal_key", None))
        print(json.dumps(detail, indent=2))
        return 0 if ok else 2

    if getattr(args, "backup_db", None) is not None:
        from analyzer.core.tir_database import backup_database

        res = backup_database(args.backup_db, getattr(args, "backup_dir", Path("backups")), hmac_key=getattr(args, "seal_key", None))
        print(json.dumps(res, indent=2))
        return 0

    if getattr(args, "restore_db", None) is not None:
        from analyzer.core.tir_database import restore_database

        target_db = getattr(args, "history_db", None) or Path("reports/tirnet_tirad/tirtcp_history.db")
        res = restore_database(args.restore_db, target_db, hmac_key=getattr(args, "seal_key", None))
        print(json.dumps(res, indent=2))
        return 0

    if getattr(args, "self_security_check", False):
        from analyzer.core.product_security import run_self_security_assessment

        res = run_self_security_assessment(Path("."))
        print(json.dumps(res, indent=2))
        return 0 if res.get("passed") else 2

    if getattr(args, "platform_sbom", None) is not None:
        from analyzer.core.product_security import export_platform_sbom

        res = export_platform_sbom(args.platform_sbom, repo_root=Path("."))
        print(json.dumps(res, indent=2))
        return 0

    try:
        host_evidence = _validate_inputs(args)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[!] Input Error: {exc}", file=sys.stderr)
        return 1

    mapper = ComplianceMapper(args.compliance_map, profile=args.compliance)

    report = ScanReport(
        target_name=args.target.name,
        engagement_id=args.engagement_id,
        compliance_profile=args.compliance,
        authorized_runtime=args.authorized,
        compliance_last_verified=mapper.last_verified,
    )

    print("=" * 72)
    print(f"TIRtcp Thick-Client Security & Compliance Scanner (v{report.tool_version})")
    print(f"Target Target      : {args.target}")
    print(f"Compliance Profile : {args.compliance.upper()} (Map Verified: {mapper.last_verified})")
    print(f"Engagement ID      : {args.engagement_id}")
    print(f"Runtime Auth Gate  : {'UNLOCKED (--authorized)' if args.authorized else 'LOCKED (Offline/Static Only)'}")
    print("=" * 72)
    unpacked_dir = unpack_embedded_payloads(args.target)
    if unpacked_dir is not None:
        print(f"Unpacked Payload   : {unpacked_dir} (auto-extracted embedded archive/resources)")
    scan_ctx = ScanContext(args.target)
    if unpacked_dir is not None:
        extra_ctx = ScanContext(unpacked_dir)
        scan_ctx.files.extend(extra_ctx.files)
    net_scope = NetworkScope(args.scope_file)
    print(f"Target Inventory   : {len(scan_ctx.files)} file(s) indexed")

    # -------------------------------------------------------------------------
    # PHASE 0: Binary & String Intelligence (works even on a single EXE)
    # -------------------------------------------------------------------------
    print("\n[Phase 0] Binary, String & .NET Intelligence (attack-surface profiling)")
    binary_endpoints: set[tuple[str, int]] = set()
    _run_stage("PE profile: stack, packing, capabilities, Authenticode (offline), manifest", "TCP-INTEL-001", str(args.target),
               lambda: scan_pe_profiles(args.target, mapper, ctx=scan_ctx), report)
    _run_stage("String intelligence: endpoints, secrets, crypto material, SQL, commands", "TCP-INTEL-010", str(args.target),
               lambda: scan_string_intel(args.target, mapper, ctx=scan_ctx, endpoints_out=binary_endpoints), report)
    _run_stage(".NET metadata intelligence: profile, P/Invoke, sensitive-API inventory", "TCP-INTEL-020", str(args.target),
               lambda: scan_dotnet_intel(args.target, mapper, ctx=scan_ctx), report)

    _run_stage("Browser / AI-browser artifacts: credential stores, flags, extensions, AI data at rest", "TCP-BRW-001", str(args.target),
               lambda: scan_browser_artifacts(args.target, mapper, ctx=scan_ctx), report)

    # .NET single-file bundles hide every assembly inside the EXE: extract, then re-run the managed/string analysers
    bundle_summaries: List[Dict[str, Any]] = []
    for rec in scan_ctx.iter_binaries():
        if not rec.is_pe or rec.ext not in (".exe", ""):
            continue
        try:
            extracted = extract_bundle(rec.path)
        except Exception as exc:  # malformed bundle must not abort the scan
            print(f"     [!] bundle extraction failed for {rec.path.name}: {exc}", file=sys.stderr)
            continue
        if not extracted:
            continue
        bundle_summaries.append({"host": rec.path.name, "files": len(extracted["files"]), "version": extracted["bundle_version"]})
        print(f"  -> .NET single-file bundle in {rec.path.name}: {len(extracted['files'])} embedded file(s) extracted")
        sub_ctx = ScanContext(extracted["dir"])
        label = f"bundle:{rec.path.name}"
        before = len(report.findings)
        _run_stage(f"Embedded assemblies of {rec.path.name}: .NET intelligence", "TCP-INTEL-020", label,
                   lambda: scan_dotnet_intel(extracted["dir"], mapper, ctx=sub_ctx, path_prefix=(extracted["dir"], label)), report)
        _run_stage(f"Embedded assemblies of {rec.path.name}: managed bytecode audit", "TCP-MGD-001", label,
                   lambda: scan_managed_bytecode(extracted["dir"], mapper), report)
        _run_stage(f"Embedded assemblies of {rec.path.name}: string intelligence", "TCP-INTEL-010", label,
                   lambda: scan_string_intel(extracted["dir"], mapper, ctx=sub_ctx, endpoints_out=binary_endpoints), report)
        for fnd in report.findings[before:]:
            fnd.affected_asset = fnd.affected_asset.replace(str(extracted["dir"]), label)
        report.add_finding(Finding(
            check_id="TCP-INTEL-020", title=".NET Single-File Bundle Unpacked for Analysis", category=".NET Intelligence",
            status=FindingStatus.OBSERVATION, severity=Severity.INFO, confidence=Confidence.HIGH, affected_asset=str(rec.path),
            summary=f"{len(extracted['files'])} embedded file(s) (bundle v{extracted['bundle_version']}) were extracted and analysed; without this step they are invisible.",
            evidence={"files": extracted["files"][:80], "skipped": extracted["skipped"]}))
    # -------------------------------------------------------------------------
    # PHASE 1: Static Binary, Signatures, Secrets/DB/Logs, Hybrid SCA & ACLs
    # -------------------------------------------------------------------------
    print("\n[Phase 1] Static Binary, Secrets, Supply-Chain & Filesystem ACLs")
    _run_stage(
        "Binary exploit mitigations (PE/ELF/Mach-O)",
        "TCP-BIN-001",
        str(args.target),
        lambda: scan_binary_hardening(args.target, mapper),
        report,
    )
    _run_stage(
        "Digital signature, timestamp & revocation verification",
        "TCP-BIN-002",
        str(args.target),
        lambda: scan_code_signatures(args.target, mapper, ctx=scan_ctx),
        report,
    )
    _run_stage(
        "Hybrid SCA (Syft/Trivy/Grype + native C/C++ DLL fingerprinting)",
        "TCP-SCA-001",
        str(args.target),
        lambda: scan_dependencies_and_native_libs(args.target, mapper),
        report,
    )
    _run_stage(
        "Offline OSV / CISA KEV / EPSS package vulnerability matching",
        "TCP-SCA-001",
        str(args.target),
        lambda: scan_offline_vulnerabilities(scan_ctx, mapper),
        report,
    )
    _run_stage(
        "Embedded DB strings, hardcoded secrets, PDB debug & PII log leaks",
        "TCP-SEC-001",
        str(args.target),
        lambda: scan_secrets_db_and_debug(args.target, mapper, ctx=scan_ctx),
        report,
    )
    if host_evidence is not None or args.live_host:
        _run_stage(
            "Filesystem & auto-update directory ACL audit",
            "TCP-HOST-001",
            str(args.target),
            lambda: scan_filesystem_acls(args.target if args.live_host else None, mapper, host_evidence=host_evidence),
            report,
        )
    else:
        report.add_finding(
            Finding(
                check_id="TCP-HOST-001",
                title="Filesystem ACL Audit Skipped (No Host Evidence and Not --live-host)",
                category="Host & Filesystem ACLs",
                status=FindingStatus.TOOLING_GAP,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=str(args.target),
                summary="ACLs of an offline copy do not reflect the assessed host. Provide --evidence from the collector or run with --live-host on the target.",
                evidence={"evidence_supplied": False, "live_host": False},
            )
        )

    # -------------------------------------------------------------------------
    # PHASE 2: Non-HTTP TLS & Offline PCAP Wire-Protocol Inspection
    # -------------------------------------------------------------------------
    print("\n[Phase 2] Network Transport & Wire-Protocol Analysis")
    pcap_endpoints: set[tuple[str, int]] = set()
    if args.pcap is not None:
        _run_stage(
            f"Offline PCAP/PCAPNG wire-protocol & SNI extraction ({args.pcap.name})",
            "TCP-NET-001",
            str(args.pcap),
            lambda: analyze_pcap_capture(args.pcap, mapper, discovered_endpoints_out=pcap_endpoints),
            report,
        )
    if not args.no_active_probe:
        _run_stage(
            "Scope-gated TLS version, cipher & certificate inspection",
            "TCP-NET-001",
            str(args.target),
            lambda: inspect_tls_endpoints(
                args.target,
                mapper,
                explicit_endpoints=args.endpoints,
                extra_discovered_endpoints=pcap_endpoints | binary_endpoints,
                scope=net_scope,
            ),
            report,
        )
    else:
        print("  -> TLS probing skipped (--no-active-probe)")
    

    # -------------------------------------------------------------------------
    # PHASE 3: Electron Fuses/ASAR, DLL Search-Order & Offline Host IPC/URI
    # -------------------------------------------------------------------------
    print("\n[Phase 3] Managed Frameworks, DLL Search-Order & Offline IPC/Handlers")
    _run_stage(
        "Electron Fuses, app.asar webPreferences & Chromium baseline audit",
        "TCP-ELEC-001",
        str(args.target),
        lambda: scan_electron_app(args.target, mapper, ctx=scan_ctx),
        report,
    )
    _run_stage(
        "Static IAT & Procmon DLL search-order hijacking audit",
        "TCP-HOST-002",
        str(args.procmon_csv or args.target),
        lambda: parse_procmon_csv(
            procmon_csv_path=args.procmon_csv,
            mapper=mapper,
            target_path=args.target,
            host_evidence=host_evidence,
        ),
        report,
    )
    _run_stage(
    ".NET assemblies (UAC manifest, deserialization, DPAPI) & Java JAR bytecode audit",
    "TCP-MGD-001",
    str(args.target),
    lambda: scan_managed_bytecode(args.target, mapper),
    report,
    )
    _run_stage(
        "Headless decompilation & code rule audit (ilspycmd / jadx / semgrep)",
        "TCP-MGD-001",
        str(args.target),
        lambda: scan_decompiled_code(args.target, mapper, semgrep_rules=args.semgrep_rules),
        report,
    )
    if host_evidence is not None:
        _run_stage(
            "Offline host Named Pipes, COM/DCOM, SYSTEM tasks & custom URI handlers",
            "TCP-IPC-001",
            str(args.evidence),
            lambda: audit_ipc_and_handlers(host_evidence, mapper),
            report,
        )
        _run_stage(
            "Host Trusted Root CA, firewall & Credential Manager hardening audit",
            "TCP-HOST-001",
            str(args.evidence),
            lambda: audit_trust_and_firewall(host_evidence, args.target, mapper),
            report,
        )

    # -------------------------------------------------------------------------
    # PHASE 4: Authorization-Gated Post-Logout Memory Hygiene
    # -------------------------------------------------------------------------
    if args.memory_dump is not None or args.authorized:
        print("\n[Phase 4] Authorization-Gated Runtime Memory Hygiene")
        _run_stage(
            "Post-logout process memory canary & token retention check",
            "TCP-MEM-001",
            str(args.memory_dump or "Runtime Memory Module"),
            lambda: analyze_post_logout_memory(
                dump_path=args.memory_dump,
                mapper=mapper,
                authorized_flag=args.authorized,
                engagement_id=args.engagement_id,
                canary_markers=args.canary_markers,
                operator=args.operator,
            ),
            report,
        )

    if args.runtime_hooks is not None:
        if not args.authorized:
            print("  -> Runtime hook trace skipped (requires --authorized flag)")
        else:
            _run_stage(
                f"Runtime API hook trace audit ({args.runtime_hooks.name})",
                "TCP-MEM-001",
                str(args.runtime_hooks),
                lambda: analyze_runtime_hooks(args.runtime_hooks, mapper),
                report,
            )

    # -------------------------------------------------------------------------
    if getattr(args, "state_diff", None) is not None:
        _run_stage(
            f"Runtime filesystem & Run-key state diff audit ({args.state_diff.name})",
            "TCP-HOST-001",
            str(args.state_diff),
            lambda: analyze_state_diff(args.state_diff, mapper),
            report,
        )

    # -------------------------------------------------------------------------
    # PHASE 5: TIRnet / TIRad & M21-M25 Enterprise Intelligence Assessment
    # -------------------------------------------------------------------------
    tir_artifacts_holder: Dict[str, Any] = {}
    has_tir_inputs = bool(
        getattr(args, "tirnet_subnet", None)
        or getattr(args, "tirnet_snapshot_json", None)
        or getattr(args, "tirad_dc", None)
        or getattr(args, "tirad_offline_bundle", None)
        or getattr(args, "tirad_sysvol_dir", None)
        or getattr(args, "entra_snapshot_json", None)
        or getattr(args, "segmentation_json", None)
        or getattr(args, "worker_result", None)
    )
    if has_tir_inputs:
        print("\n[Phase 5] TIRnet / TIRad Infrastructure & AD Assessment (M1-M25)")
        tir_target_label = (
            ",".join(getattr(args, "tirnet_subnet", None) or [])
            or str(
                getattr(args, "tirad_domain", None)
                or getattr(args, "tirad_offline_bundle", None)
                or getattr(args, "tirad_sysvol_dir", None)
                or getattr(args, "tirnet_snapshot_json", None)
                or "tirnet_tirad"
            )
        )

        def _run_tir_stage() -> List[Finding]:
            arts, fnds = run_integrated_tirnet_tirad(
                engagement_id=getattr(args, "engagement_id", "TIRNET-ENG"),
                out_dir=Path(getattr(args, "output", "reports")),
                assessment_mode=getattr(args, "assessment_mode", "unauth"),
                target_specs=getattr(args, "tirnet_subnet", None) or [],
                tirnet_snapshot_json=getattr(args, "tirnet_snapshot_json", None),
                dc_host=getattr(args, "tirad_dc", None),
                domain=getattr(args, "tirad_domain", None),
                tirad_offline_bundle=getattr(args, "tirad_offline_bundle", None),
                tirad_sysvol_dir=getattr(args, "tirad_sysvol_dir", None),
                entra_snapshot_json=getattr(args, "entra_snapshot_json", None),
                segmentation_json=getattr(args, "segmentation_json", None),
                compare_unauth_json=getattr(args, "compare_unauth_json", None),
                profile_name=getattr(args, "tirnet_profile", None),
                allowlist_cidrs=getattr(args, "tirnet_allowlist", None) or None,
                resume_checkpoint=bool(getattr(args, "tirnet_resume", False)),
                triage_json=getattr(args, "tirnet_triage_json", None),
                previous_report_json=getattr(args, "tirnet_previous_json", None),
                enable_ai_triage=bool(getattr(args, "ai_triage", False)),
                ollama_url=str(getattr(args, "ollama_url", "http://127.0.0.1:11434") or "http://127.0.0.1:11434"),
                ollama_model=str(getattr(args, "ollama_model", "llama3.1:8b") or "llama3.1:8b"),
                history_db_path=getattr(args, "history_db", None),
                webhook_url=getattr(args, "webhook_url", None),
                webhook_min_severity=str(getattr(args, "webhook_min_severity", "high") or "high"),
                policy_gate_name=getattr(args, "policy_gate", None),
                seal_evidence=bool(getattr(args, "seal_evidence", False)),
                seal_hmac_key=getattr(args, "seal_key", None),
                evidence_max_age_days=int(getattr(args, "evidence_max_age_days", 30)),
                evidence_repo_dir=getattr(args, "evidence_repo", None),
                export_evidence_zip=bool(getattr(args, "export_evidence_zip", False)),
                risk_config_path=getattr(args, "risk_config", None),
                compensating_controls=getattr(args, "compensating_controls", None) or None,
                strict_suppression=bool(getattr(args, "strict_suppression", False)),
                client_id=str(getattr(args, "client_id", "default") or "default"),
                operator=str(getattr(args, "operator", None) or "tirtcp"),
                threat_intel_json=getattr(args, "threat_intel_json", None),
                worker_result_paths=[Path(p) for p in (getattr(args, "worker_result", None) or [])],
                ticket_provider=getattr(args, "ticket_export", None),
                timeout=float(getattr(args, "tirnet_timeout", 2.0)),
                max_workers=int(getattr(args, "tirnet_workers", 16)),
            )
            tir_artifacts_holder.update(arts)
            return fnds

        _run_stage(
            "TIRnet / TIRad integrated assessment, M21-M25 intelligence & reporting",
            "TIRNET-DISC-001",
            tir_target_label,
            _run_tir_stage,
            report,
        )

    # Report Export & Executive Summary
    # -------------------------------------------------------------------------
    report.add_finding(build_coverage_finding(args, scan_ctx, report, host_evidence, bundle_summaries))
    if not args.no_group:
        report.deduplicate_findings()
        report.correlate_root_causes()
    retest_summary = None
    if args.baseline_report and args.baseline_report.exists():
        retest_summary = report.apply_baseline_diff(args.baseline_report)
        print(
            f"Retest Baseline    : New={retest_summary['new_actionable']} | "
            f"Persistent={retest_summary['persistent_actionable']} | "
            f"Fixed={retest_summary['fixed_since_baseline']}"
        )
    safe_stem = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in args.target.stem)
    written = report.write_outputs(args.output, base_name=f"tirtcp_{safe_stem}")
    counts = report.summary_counts()

    sev_breakdown = {s.value: 0 for s in Severity}
    for f in report.findings:
        if f.status in (FindingStatus.FAIL, FindingStatus.EVIDENCE_OF_RETENTION):
            sev_breakdown[f.severity.value] += 1

    print("\n" + "=" * 72)
    print("TIRtcp Assessment Summary")
    print("-" * 72)
    print(
        f"Status Breakdown   : Fail={counts['Fail']} | Verified Pass={counts['Verified Pass']} | "
        f"Retention Evidence={counts['Evidence of Retention']} | "
        f"Manual Required={counts['Manual Required']} | Tooling Gap={counts['Tooling Gap']} | Observations={counts['Observation']}"
    )
    print(
        f"Actionable Severity: Critical={sev_breakdown['Critical']} | High={sev_breakdown['High']} | "
        f"Medium={sev_breakdown['Medium']} | Low={sev_breakdown['Low']} | Info={sev_breakdown['Info']}"
    )
    print("-" * 72)
    print(f"HTML Report        : {written['html'].resolve()}")
    print(f"JSON Findings      : {written['json'].resolve()}")
    print(f"SARIF v2.1.0       : {written['sarif'].resolve()}")
    if getattr(args, "sbom", False):
        sbom_out = export_cyclonedx_sbom(report.to_dict(), written["json"].with_name(written["json"].stem + "_sbom.cdx.json"))
        print(f"CycloneDX SBOM     : {sbom_out.resolve()}")
    if getattr(args, "pdf", False):
        pdf_out = export_html_to_pdf(written["html"])
        if pdf_out:
            print(f"PDF Report         : {pdf_out.resolve()}")
        else:
            print("PDF Report         : Skipped (WeasyPrint/GTK3 runtime not installed)")
    print("=" * 72)
    risk = report.compute_risk_score()
    print(f"Overall Risk Score : {risk['risk_score']}/100 ({risk['risk_rating']})")
    if getattr(args, "serve_ui", False):
        from analyzer.integrations.tir_web_ui import serve_workbench

        db_target = Path(args.history_db) if getattr(args, "history_db", None) else (Path(args.output) / "tirnet_tirad" / "tirtcp_history.db")
        serve_workbench(db_path=db_target, port=int(getattr(args, "ui_port", 8765)), api_token=getattr(args, "ui_token", None))

    pg = tir_artifacts_holder.get("policy_gate")
    if isinstance(pg, dict) and not pg.get("passed", True):
        print(f"[!] Policy gate '{pg.get('policy_name')}' failed -> exit 2", file=sys.stderr)
        return 2

    if args.fail_on != "none":
        order = ["info", "low", "medium", "high", "critical"]
        gate = order.index(args.fail_on)
        for f in report.findings:
            if f.status in (FindingStatus.FAIL, FindingStatus.EVIDENCE_OF_RETENTION) and order.index(f.severity.value.lower()) >= gate:
                print(f"[!] CI gate: finding at/above '{args.fail_on}' present -> exit 2", file=sys.stderr)
                return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
