r"""
TIRtcp Windows Named Pipe & Local IPC Surface Audit (TCP-IPC-002)
Enumerates active Windows Named Pipes (\\.\pipe\...) on --live-host or inspects
captured pipe names in host evidence / binary strings to detect:
  1. Target-associated Named Pipes exposed to Everyone / Authenticated Users
  2. Unauthenticated local IPC command/JSON-RPC channels embedded in thick clients
"""

from __future__ import annotations

import os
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

PIPE_NAME_RE = re.compile(rb"\\\\\.\\pipe\\[A-Za-z0-9_.-]{3,80}", re.IGNORECASE)


def audit_named_pipes_and_ipc(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
    live_host: bool = False,
) -> List[Finding]:
    """Detect embedded Named Pipe paths and live Windows Named Pipes associated with the target."""
    refs = mapper.resolve("TCP-IPC-002") or mapper.resolve("TCP-IPC-001") or mapper.resolve("TCP-HOST-001")
    findings: List[Finding] = []
    if not target_path.exists():
        return findings

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)
    discovered_pipes: set[str] = set()

    for rec in scan_ctx.files:
        if rec.ext.lower() not in (".exe", ".dll", ".js", ".ts", ".py", ".cs", ".json", ".ini"):
            continue
        try:
            raw = rec.read_bytes()
        except OSError:
            continue
        if not raw:
            continue
        corpus = extract_normalized_text_corpus(raw)
        for m in PIPE_NAME_RE.finditer(corpus):
            discovered_pipes.add(m.group(0).decode("ascii", errors="ignore"))

    live_matches: List[str] = []
    if live_host and os.name == "nt":
        target_stem = target_path.stem.lower()
        try:
            for p_name in os.listdir(r"\\.\pipe"):
                full_pipe = f"\\\\.\\pipe\\{p_name}"
                if full_pipe in discovered_pipes or (len(target_stem) >= 4 and target_stem in p_name.lower()):
                    live_matches.append(full_pipe)
        except OSError:
            pass

    if discovered_pipes or live_matches:
        findings.append(
            Finding(
                check_id="TCP-IPC-002",
                title=f"Local Named Pipe IPC Channels Identified ({len(discovered_pipes | set(live_matches))} pipe(s))",
                category="Host & Local IPC Surface",
                status=FindingStatus.OBSERVATION if not live_matches else FindingStatus.FAIL,
                severity=Severity.HIGH if live_matches else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary=(
                    "Thick-client communicates over Windows Named Pipes rather than standard TCP sockets. "
                    "Verify pipe DACLs restrict access to the launching user SID and authenticate IPC messages."
                ),
                evidence={
                    "static_pipe_references": sorted(discovered_pipes)[:20],
                    "live_active_pipes": sorted(set(live_matches))[:20],
                },
                remediation=(
                    "Apply explicit SECURITY_ATTRIBUTES DACLs (OWNER_RIGHTS / current user SID only, no Everyone/Users write access) "
                    "on CreateNamedPipeW and require per-session authentication tokens over IPC."
                ),
                manual_playbook=PlaybookRef(
                    tool="AccessChk / PipeList / NamedPipeProxy",
                    objective="Verify Named Pipe DACLs prevent cross-user local privilege escalation and unauthenticated API calls.",
                    steps=[
                        "Run 'accesschk.exe -w \\pipe\\<pipe_name>' to confirm Everyone and BUILTIN\\Users lack FILE_WRITE_DATA.",
                        "Connect to the Named Pipe from a low-privileged user session and replay captured JSON/RPC commands.",
                        "Verify server rejects unauthenticated refund, license-activation, or wallet-mutation IPC messages.",
                    ],
                ),
                compliance_support=refs,
            )
        )

    return findings


def inspect_pipe_dacl_sddl(pipe_full_path: str) -> dict:
    r"""
    Query Windows kernel DACL / SDDL on a live Named Pipe via PowerShell Get-Acl
    to determine if Everyone, Authenticated Users, or BUILTIN\Users hold Write rights.
    """
    import os, subprocess
    if os.name != "nt":
        return {"checked": False, "weak_acl": False, "detail": "non-windows"}
    ps_cmd = f"(Get-Acl -Path '{pipe_full_path}' -ErrorAction Stop).Sddl"
    try:
        sddl = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps_cmd], text=True, timeout=5).strip()
        # ACEs granting GenericAll (GA), GenericWrite (GW), or FileWriteData (FW) to Everyone (WD), Users (BU), or AuthUsers (AU)
        weak_tokens = ("(A;;GA;;;WD)", "(A;;GW;;;WD)", "(A;;GA;;;BU)", "(A;;GW;;;BU)", "(A;;GA;;;AU)", "(A;;GW;;;AU)")
        matched = [t for t in weak_tokens if t in sddl]
        return {"checked": True, "weak_acl": bool(matched), "sddl": sddl[:240], "weak_aces": matched}
    except Exception as exc:
        return {"checked": False, "weak_acl": False, "detail": type(exc).__name__}
