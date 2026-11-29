"""
TIRtcp MITRE ATT&CK Mapping, Defender Detection Analytics & 6-Surface Inventory Builder
Enriches findings with ATT&CK techniques + blue-team detection ideas and populates
the 6-surface AttackSurfaceInventory from scan context and emitted findings.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from analyzer.core.context import ScanContext
from analyzer.core.schema import Finding, FindingStatus
from analyzer.core.surface_inventory import AttackSurfaceInventory, InventoryEntry

ATTCK_BY_CHECK: Dict[str, Dict[str, str]] = {
    "TCP-BIN-001": {
        "technique": "T1574 / T1055 (Binary Mitigation & Memory Corruption Resistance)",
        "detection": "Monitor EDR/Windows Event 1000/1001 crash dumps and abnormal child process spawns from unsigned/unhardened binaries.",
    },
    "TCP-INTEL-004": {
        "technique": "T1553.002 (Subvert Trust Controls: Code Signing)",
        "detection": "Alert via Sysmon Event ID 1/7 when unsigned executables or expired-cert binaries execute outside approved developer directories.",
    },
    "TCP-IPC-002": {
        "technique": "T1559 (Inter-Process Communication)",
        "detection": "Audit Windows Security Event 5145 / Sysmon Event ID 17-18 (PipeEvent) for cross-user connections to application Named Pipes.",
    },
    "TCP-MCP-001": {
        "technique": "T1059 / T1204.002 (Command & Scripting Interpreter / Malicious Link)",
        "detection": "Monitor Sysmon Event ID 1 for desktop AI clients spawning npx, uvx, powershell.exe, or cmd.exe child processes.",
    },
    "TCP-STOR-001": {
        "technique": "T1555.003 / T1539 (Credentials from Web Browsers / Steal Web Session Cookie)",
        "detection": "Monitor Sysmon Event ID 11/10 for non-browser processes reading Local State, LevelDB, or Cookies directories.",
    },
    "TCP-SEC-001": {
        "technique": "T1552.001 (Unsecured Credentials: Credentials In Files)",
        "detection": "Alert on outbound API calls using static/embedded keys from non-standard client IPs or anomalous user agents.",
    },
    "TCP-API-001": {
        "technique": "T1190 (Exploit Public-Facing / Local API Application)",
        "detection": "Alert on bursts of HTTP 401/403/500 responses, unauthenticated /admin or /refund calls, and anomalous wallet balance mutations.",
    },
    "TCP-HDR-001": {
        "technique": "T1185 / T1557 (Browser Session Hijacking / Adversary-in-the-Middle)",
        "detection": "Verify reverse-proxy/gateway telemetry enforces HSTS, CSP, and strict Origin allowlists on all API responses.",
    },
    "TCP-AI-001": {
        "technique": "T1557 / T1059 (TLS Validation Bypass & Unsafe Command Execution)",
        "detection": "Inspect egress TLS proxy logs for clients accepting self-signed/untrusted certificates and EDR process trees for shell=True spawns.",
    },
    "TCP-QT-001": {
        "technique": "T1027 / T1204 (Obfuscated/Compiled Resources & External URL Invocation)",
        "detection": "Monitor child browser/shell spawns triggered by Qt.openUrlExternally() from desktop UI processes.",
    },
}


def enrich_findings_with_attck(findings: List[Finding]) -> None:
    """Attach MITRE ATT&CK technique IDs and defender detection ideas to finding evidence."""
    for f in findings:
        meta = ATTCK_BY_CHECK.get(f.check_id)
        if meta:
            ev = dict(f.evidence or {})
            ev.setdefault("mitre_attack", meta["technique"])
            ev.setdefault("defender_detection_analytic", meta["detection"])
            f.evidence = ev


def build_six_surface_inventory(
    target_path: Path,
    scan_ctx: ScanContext,
    findings: List[Finding],
    build_sha256: str = "",
) -> AttackSurfaceInventory:
    """Construct a deduplicated 6-surface inventory from scanned artifacts and findings."""
    inv = AttackSurfaceInventory(build_sha256=build_sha256, tool_version="2.1.0")

    # Surface 6: Binary & Surface 4: Storage from file context
    for rec in scan_ctx.files[:250]:
        ext = rec.ext.lower()
        if ext in (".exe", ".dll", ".so", ".dylib"):
            bin_fails = [f for f in findings if f.check_id in ("TCP-BIN-001", "TCP-INTEL-004") and f.status == FindingStatus.FAIL]
            inv.add(
                InventoryEntry(
                    surface="binary",
                    identifier=rec.path.name,
                    discovered_by="PE/Binary Static Scanner",
                    verify_points=["signature_intact", "aslr_dep_cfg", "embedded_secrets"],
                    state="Fail" if bin_fails else "Pass",
                    reason=bin_fails[0].title if bin_fails else "Binary mitigations and signature checks passed.",
                )
            )
        elif ext in (".sqlite", ".db", ".json", ".ini", ".log") or rec.path.name.lower() in ("local state", "cookies"):
            stor_fails = [f for f in findings if f.check_id in ("TCP-STOR-001", "TCP-LIC-001", "TCP-SEC-001") and f.status == FindingStatus.FAIL]
            inv.add(
                InventoryEntry(
                    surface="storage",
                    identifier=str(rec.path.name),
                    discovered_by="Filesystem & Storage Audit",
                    verify_points=["acls", "encryption_at_rest", "post_logout_cleanup"],
                    state="Fail" if stor_fails else "Pass",
                    reason=stor_fails[0].title if stor_fails else "No unencrypted token/secret exposure detected.",
                )
            )

    # Surfaces 1, 2, 3, 5 from finding evidence
    for f in findings:
        ev = f.evidence or {}
        for route in ev.get("discovered_routes") or []:
            inv.add(
                InventoryEntry(
                    surface="links_endpoints",
                    identifier=str(route),
                    discovered_by=f.check_id,
                    verify_points=["auth_required", "idor_two_accounts", "rate_limiting", "input_validation"],
                    state="Fail" if f.status == FindingStatus.FAIL else "Not tested",
                    reason="" if f.status == FindingStatus.FAIL else "Discovered statically; supply --local-url / two role accounts for active verification.",
                )
            )
        for dl in ev.get("discovered_deeplinks") or []:
            inv.add(
                InventoryEntry(
                    surface="inputs_entrypoints",
                    identifier=str(dl),
                    discovered_by="TCP-MCP-001",
                    verify_points=["uri_injection", "confirmation_prompt", "config_tamper"],
                    state="Fail" if f.status == FindingStatus.FAIL else "Not tested",
                    reason="" if f.status == FindingStatus.FAIL else "Custom URI scheme discovered; run interactive deeplink fuzz harness.",
                )
            )
        for pipe in (ev.get("live_active_pipes") or []) + (ev.get("static_pipe_references") or []):
            inv.add(
                InventoryEntry(
                    surface="communications",
                    identifier=str(pipe),
                    discovered_by="TCP-IPC-002",
                    verify_points=["pipe_dacl", "ipc_authentication", "message_tampering"],
                    state="Fail" if f.status == FindingStatus.FAIL else "Not tested",
                    reason="" if f.status == FindingStatus.FAIL else "Named Pipe discovered; verify DACL with AccessChk.",
                )
            )
        if f.check_id in ("TCP-HOST-001", "TCP-ACL-001"):
            inv.add(
                InventoryEntry(
                    surface="execution_privilege",
                    identifier=str(target_path),
                    discovered_by=f.check_id,
                    verify_points=["install_dir_acls", "dll_sideloading", "update_integrity"],
                    state="Fail" if f.status == FindingStatus.FAIL else ("Blocked" if f.status == FindingStatus.TOOLING_GAP else "Pass"),
                    reason=f.summary[:140],
                )
            )

    if not inv.entries:
        inv.add(
            InventoryEntry(
                surface="binary",
                identifier=target_path.name,
                discovered_by="ScanContext",
                verify_points=["baseline_scan"],
                state="Pass",
                reason="Target scanned with zero actionable binary failures.",
            )
        )
    return inv
