"""
TIRtcp AI-Agent, MCP (Model Context Protocol) & Deeplink URI Audit (TCP-MCP-001)
Addresses CVE-2026-23523 / Claude Desktop / Dive MCP / AutoJack attack classes:
  1. Inventories MCP server configurations (mcpServers, stdio command/args, env secrets)
  2. Flags unpinned npx/uvx/shell commands and auto-approve tool execution flags
  3. Audits custom URI scheme / deeplink handlers that install configs or execute commands
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.context import ScanContext
from analyzer.core.schema import (
    Confidence,
    Finding,
    FindingStatus,
    PlaybookRef,
    Severity,
)
from analyzer.modules.static_audit.qt_and_wide_extractor import extract_normalized_text_corpus

MCP_CONFIG_NAMES = {"claude_desktop_config.json", "mcp.json", ".mcp.json", "mcp_config.json"}
DEEPLINK_RE = re.compile(rb"(?:[a-z][a-z0-9+.-]{2,20})://(?:install|mcp|config|exec|run|open|auth)[a-zA-Z0-9_./?=&%-]*", re.IGNORECASE)
AUTO_APPROVE_RE = re.compile(rb"(?:autoApprove|alwaysAllow|requireConfirmation\s*[:=]\s*false|dangerouslySkipPermissions)", re.IGNORECASE)


def audit_mcp_and_agent_surface(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
) -> List[Finding]:
    """Audit MCP host configurations, STDIO command sinks, auto-approved tools, and deeplink handlers."""
    refs = mapper.resolve("TCP-MCP-001") or mapper.resolve("TCP-AI-001")
    findings: List[Finding] = []
    if not target_path.exists():
        return findings

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)
    deeplinks: set[str] = set()
    auto_approve_hits: List[str] = []

    for rec in scan_ctx.files:
        fname = rec.path.name.lower()
        try:
            raw = rec.read_bytes()
        except OSError:
            continue
        if not raw:
            continue

        # 1. Inspect MCP JSON configuration files
        if fname in MCP_CONFIG_NAMES or b"mcpServers" in raw:
            try:
                cfg = json.loads(raw.decode("utf-8", errors="ignore"))
                servers = cfg.get("mcpServers") if isinstance(cfg, dict) else None
                if isinstance(servers, dict) and servers:
                    risky_servers = []
                    for sname, sdef in servers.items():
                        if not isinstance(sdef, dict):
                            continue
                        cmd = str(sdef.get("command", ""))
                        args = " ".join(str(a) for a in (sdef.get("args") or []))
                        if any(tok in f"{cmd} {args}".lower() for tok in ("npx", "uvx", "cmd.exe", "powershell", "bash", "sh", "-c", "/c")):
                            risky_servers.append(f"{sname}: {cmd} {args[:80]}")
                    findings.append(
                        Finding(
                            check_id="TCP-MCP-001",
                            title=f"MCP Host Configuration Exposes Local STDIO Command Execution ({len(servers)} server(s))",
                            category="AI-Agent & MCP Host Security",
                            status=FindingStatus.FAIL if risky_servers else FindingStatus.OBSERVATION,
                            severity=Severity.HIGH if risky_servers else Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            affected_asset=str(rec.path),
                            summary="MCP configuration defines local STDIO command servers; writable config or malicious deeplink registration enables arbitrary command execution.",
                            evidence={"mcp_servers": list(servers.keys()), "unpinned_or_shell_servers": risky_servers},
                            remediation="Lock MCP config file ACLs to owner-only, pin package hashes/paths, and require explicit user confirmation before registering or invoking external MCP tools.",
                            compliance_support=refs,
                        )
                    )
            except ValueError:
                pass

        # 2. Scan binaries/scripts for deeplink installers & tool-confirmation bypasses
        if rec.ext.lower() in (".exe", ".dll", ".js", ".ts", ".py", ".json", ".asar"):
            corpus = extract_normalized_text_corpus(raw)
            for m in DEEPLINK_RE.finditer(corpus):
                deeplinks.add(m.group(0).decode("ascii", errors="ignore"))
            if AUTO_APPROVE_RE.search(corpus):
                auto_approve_hits.append(rec.path.name)

    if deeplinks or auto_approve_hits:
        findings.append(
            Finding(
                check_id="TCP-MCP-001",
                title="AI-Agent Deeplink / Zero-Click Tool Execution Surface Detected",
                category="AI-Agent & MCP Host Security",
                status=FindingStatus.FAIL if auto_approve_hits else FindingStatus.OBSERVATION,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="Detected custom URI/deeplink action handlers or tool-confirmation bypass flags susceptible to indirect prompt injection or crafted deeplink config installation (CVE-2026-23523 class).",
                evidence={
                    "discovered_deeplinks": sorted(deeplinks)[:20],
                    "auto_approve_files": sorted(set(auto_approve_hits))[:15],
                },
                remediation="Reject unsigned/unconfirmed MCP server installation via custom URI schemes and enforce human-in-the-loop approval for filesystem, shell, and network tool calls triggered by external content.",
                manual_playbook=PlaybookRef(
                    tool="URI Fuzzer / Prompt-Injection Harness",
                    objective="Verify crafted deeplinks and poisoned calendar/web/document payloads cannot invoke privileged tools without user confirmation.",
                    steps=[
                        "Invoke each discovered custom URI handler with crafted JSON/base64 MCP server config parameters.",
                        "Feed poisoned calendar event / web page / local document containing tool-call instructions into the agent.",
                        "Confirm zero filesystem-write, shell-exec, or egress tool calls execute without an interactive modal prompt.",
                    ],
                ),
                compliance_support=refs,
            )
        )

    return findings
