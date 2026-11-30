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
        re.compile(rb"(?:strcpy|strcat|sprintf|vsprintf|gets|wsprintfA|wcscpy)"),
        "Replace banned unbounded string/memory functions with bounds-checked equivalents (strncpy_s, snprintf).",
    ),
    (
        "TCP-SAST-002",
        "TCP-SAST-REG-001",
        "Insecure Windows Registry Autostart or Unquoted Service Path",
        Severity.MEDIUM,
        re.compile(r"(?:CurrentVersion\\Run|SERVICE_ALL_ACCESS)".encode("ascii"), re.IGNORECASE),
        "Quote service binary paths and restrict registry write operations to least-privileged HKCU/HKLM keys.",
    ),
    (
        "TCP-SAST-003",
        "TCP-SAST-TMP-001",
        "Insecure Predictable Temporary File or Debug TLS Bypass Configuration",
        Severity.MEDIUM,
        re.compile(r"(?:\\Windows\\Temp\\|\bmktemp\b|\btmpnam\b|NODE_TLS_REJECT_UNAUTHORIZED)".encode("ascii"), re.IGNORECASE),
        "Use OS-randomized per-user temporary files and remove NODE_TLS_REJECT_UNAUTHORIZED=0 / debug flags.",
    ),
    (
        "TCP-SAST-004",
        "TCP-SAST-RNG-001",
        "Weak Non-Cryptographic Random Number Generator Usage",
        Severity.MEDIUM,
        re.compile(r"\b(?:rand|srand|Math\.random|Random\(\)\.Next|random\.random)\b".encode("ascii")),
        "Replace non-cryptographic RNGs with a CSPRNG for security-sensitive values.",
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

    refs = mapper.resolve("TCP-SAST-001") or mapper.resolve("TCP-BIN-001")
    findings: List[Finding] = []
    files = [target_path] if target_path.is_file() else sorted(p for p in target_path.rglob("*") if p.is_file())

    for fpath in files:
        ext = fpath.suffix.lower()
        if ext not in TEXT_EXTS and ext not in BIN_EXTS:
            continue
        try:
            raw = fpath.read_bytes()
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
                    locations.append(f"{fpath.name}:line {line_no} ({m.group(0).decode('utf-8', errors='replace')[:40]})")
                else:
                    off = m.start()
                    locations.append(f"{fpath.name}@offset 0x{off:08X} ({m.group(0).decode('ascii', errors='replace')[:40]})")

            dev_card = build_developer_remediation_card(kb_key, locations[0], priority=sev.value)
            findings.append(
                Finding(
                    check_id=check_id,
                    title=title,
                    category="Static Application Security Testing (SAST)",
                    status=FindingStatus.FAIL,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    affected_asset=str(fpath),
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
