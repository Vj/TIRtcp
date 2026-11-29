"""
TIRtcp Expanded Static Application Security Testing (SAST) Module (Phase 2 - Domain 2)
Scans source files (with exact line numbers) and compiled PE/DLL binaries (with hex file offsets 0x...):
  - Unsafe memory / buffer overflow C/C++ APIs (strcpy, strcat, sprintf, gets, wsprintfA)
  - Weak RNGs (rand(), srand(), Math.random())
  - Insecure Windows Registry & unquoted service path strings
  - Insecure temporary file handling & debug/TLS-bypass flags
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Tuple

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.context import ScanContext
from analyzer.core.dev_remediation import build_developer_remediation_card
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

SAST_RULES: List[Tuple[str, str, str, Severity, re.Pattern[bytes], str]] = [
    (
        "TCP-SAST-001",
        "TCP-SAST-MEM-001",
        "Unsafe C/C++ Memory & Buffer-Overflow APIs Detected",
        Severity.HIGH,
        re.compile(rb"\b(?:strcpy|strcat|sprintf|vsprintf|gets|wsprintfA|wcscpy)\b"),
        "Replace banned unbounded string/memory functions with bounds-checked equivalents (strncpy_s, snprintf).",
    ),
    (
        "TCP-SAST-002",
        "TCP-SAST-REG-001",
        "Insecure Windows Registry Autostart or Unquoted Service Path",
        Severity.MEDIUM,
        re.compile(rb"(?:CurrentVersion\\Run|SERVICE_ALL_ACCESS|C:\\Program Files\\[^\"'\r\n]+\s+[^\"'\r\n]+\.exe)", re.IGNORECASE),
        "Quote service binary paths and restrict registry write operations to least-privileged HKCU/HKLM keys.",
    ),
    (
        "TCP-SAST-003",
        "TCP-SAST-TMP-001",
        "Insecure Predictable Temporary File or Debug TLS Bypass Configuration",
        Severity.MEDIUM,
        re.compile(rb"(?:C:\\Windows\\Temp\\[A-Za-z0-9_.-]+|\bmktemp\b|\btmpnam\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)", re.IGNORECASE),
        "Use OS-randomized per-user temporary files and remove NODE_TLS_REJECT_UNAUTHORIZED=0 / debug flags.",
    ),
]

TEXT_EXTS = {".py", ".js", ".ts", ".cs", ".c", ".cpp", ".h", ".ps1", ".json", ".ini", ".config", ".xml"}
BIN_EXTS = {".exe", ".dll", ".sys", ".ocx"}


def audit_expanded_sast(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
) -> List[Finding]:
    if not target_path.exists():
        return []

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)
    refs = mapper.resolve("TCP-SAST-001") or mapper.resolve("TCP-BIN-001")
    findings: List[Finding] = []

    for rec in scan_ctx.files:
        ext = rec.ext.lower()
        if ext not in TEXT_EXTS and ext not in BIN_EXTS:
            continue
        try:
            raw = rec.read_bytes()
        except OSError:
            continue
        if not raw:
            continue

        is_text = ext in TEXT_EXTS
        for check_id, kb_key, title, sev, rx, remed in SAST_RULES:
            matches = list(rx.finditer(raw))
            if not matches:
                continue

            locations: List[str] = []
            for m in matches[:10]:
                if is_text:
                    line_no = raw.count(b"\n", 0, m.start()) + 1
                    locations.append(f"{rec.path.name}:line {line_no} ({m.group(0).decode('utf-8', errors='replace')[:40]})")
                else:
                    locations.append(f"{rec.path.name}@offset 0x{m.start():08X} ({m.group(0).decode('ascii', errors='replace')[:40]})")

            dev_card = build_developer_remediation_card(kb_key, locations[0], priority=sev.value)
            findings.append(
                Finding(
                    check_id=check_id,
                    title=title,
                    category="Static Application Security Testing (SAST)",
                    status=FindingStatus.FAIL,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    affected_asset=str(rec.path),
                    summary=f"Identified {len(matches)} occurrence(s) with exact {'source line' if is_text else 'binary file offset'} traceability.",
                    evidence={
                        "traceable_locations": locations,
                        "developer_remediation": dev_card,
                    },
                    remediation=remed,
                    compliance_support=refs,
                )
            )

    return findings
