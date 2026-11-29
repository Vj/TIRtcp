r"""
TIRtcp Windows Named Pipe & Local IPC Surface Audit (TCP-IPC-002)
Enumerates active Windows Named Pipes (\\.\pipe\...) on --live-host, inspects
captured pipe names in binary strings, and correlates Procmon CSV pipe events
(\Device\NamedPipe\...) by Process Name without false positives when Procmon data is absent.
"""

from __future__ import annotations

import csv
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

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

PIPE_NAME_RE = re.compile(
    re.escape(bytes([92])) + b"{1,4}" + re.escape(b"." + bytes([92]) + b"pipe" + bytes([92])) + b"([A-Za-z0-9_.-]{3,80})",
    re.IGNORECASE,
)

PIPE_OPS = {"createfile", "readfile", "writefile", "deviceiocontrol", "createpipe", "createnamedpipe"}


def inspect_pipe_dacl_sddl(pipe_full_path: str) -> dict:
    r"""
    Query Windows kernel DACL / SDDL on a live Named Pipe via PowerShell Get-Acl
    to determine if Everyone, Authenticated Users, or BUILTIN\Users hold Write rights.
    """
    if os.name != "nt":
        return {"checked": False, "weak_acl": False, "detail": "non-windows"}
    ps_cmd = f"(Get-Acl -Path '{pipe_full_path}' -ErrorAction Stop).Sddl"
    try:
        sddl = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps_cmd], text=True, timeout=5).strip()
        weak_tokens = ("(A;;GA;;;WD)", "(A;;GW;;;WD)", "(A;;GA;;;BU)", "(A;;GW;;;BU)", "(A;;GA;;;AU)", "(A;;GW;;;AU)")
        matched = [t for t in weak_tokens if t in sddl]
        return {"checked": True, "weak_acl": bool(matched), "sddl": sddl[:240], "weak_aces": matched}
    except Exception as exc:
        return {"checked": False, "weak_acl": False, "detail": type(exc).__name__}


def _normalize_pipe_device_path(raw_path: str) -> Optional[str]:
    """Convert \\Device\\NamedPipe\\Foo or \\\\.\\pipe\\Foo into canonical \\\\.\\pipe\\Foo."""
    low = raw_path.lower()
    if "\\device\\namedpipe\\" in low:
        idx = low.index("\\device\\namedpipe\\") + len("\\device\\namedpipe\\")
        leaf = raw_path[idx:].split("\\", 1)[0].strip()
        return f"\\\\.\\pipe\\{leaf}" if leaf else None
    if "\\\\.\\pipe\\" in low:
        idx = low.index("\\\\.\\pipe\\") + len("\\\\.\\pipe\\")
        leaf = raw_path[idx:].split("\\", 1)[0].strip()
        return f"\\\\.\\pipe\\{leaf}" if leaf else None
    return None


def parse_procmon_pipe_events(
    procmon_csv: Optional[Path],
    target_process_names: Optional[set[str]] = None,
) -> Dict[str, Any]:
    """
    Parse Procmon CSV output for Named Pipe activity (\\Device\\NamedPipe\\...) and correlate
    by Process Name. Returns empty structures with zero false positives when procmon_csv is absent.
    """
    if procmon_csv is None or not procmon_csv.exists() or not procmon_csv.is_file():
        return {"present": False, "correlated_pipes": {}, "events": []}

    target_low = {p.lower() for p in (target_process_names or set()) if len(p.strip()) >= 3}
    correlated: Dict[str, Dict[str, Any]] = {}
    matched_events: List[Dict[str, str]] = []

    try:
        with procmon_csv.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                path_val = str(row.get("Path") or row.get("path") or "")
                norm_pipe = _normalize_pipe_device_path(path_val)
                if not norm_pipe:
                    continue

                op_val = str(row.get("Operation") or row.get("operation") or "")
                if op_val and op_val.lower() not in PIPE_OPS:
                    continue

                proc_name = str(row.get("Process Name") or row.get("ProcessName") or row.get("process_name") or "").strip()
                res_val = str(row.get("Result") or row.get("result") or "").strip()
                pid_val = str(row.get("PID") or row.get("pid") or "").strip()

                # Correlate when target_process_names is empty (pre-filtered capture) or matches target process
                is_target_proc = (not target_low) or (proc_name.lower() in target_low)
                if not is_target_proc and norm_pipe not in correlated:
                    continue

                entry = correlated.setdefault(
                    norm_pipe,
                    {"processes": set(), "operations": set(), "results": set(), "pids": set()},
                )
                if proc_name:
                    entry["processes"].add(proc_name)
                if op_val:
                    entry["operations"].add(op_val)
                if res_val:
                    entry["results"].add(res_val)
                if pid_val:
                    entry["pids"].add(pid_val)

                if len(matched_events) < 50:
                    matched_events.append({
                        "pipe": norm_pipe,
                        "process": proc_name,
                        "pid": pid_val,
                        "operation": op_val,
                        "result": res_val,
                    })
    except OSError:
        return {"present": False, "correlated_pipes": {}, "events": []}

    serialized_pipes = {
        k: {
            "processes": sorted(v["processes"]),
            "operations": sorted(v["operations"]),
            "results": sorted(v["results"]),
            "pids": sorted(v["pids"]),
        }
        for k, v in correlated.items()
    }
    return {"present": True, "correlated_pipes": serialized_pipes, "events": matched_events}


def audit_named_pipes_and_ipc(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
    live_host: bool = False,
    procmon_csv: Optional[Path] = None,
) -> List[Finding]:
    """Detect embedded Named Pipe paths, live Windows Named Pipes, and Procmon pipe I/O correlated to the target."""
    refs = mapper.resolve("TCP-IPC-002") or mapper.resolve("TCP-IPC-001") or mapper.resolve("TCP-HOST-001")
    findings: List[Finding] = []
    if not target_path.exists():
        return findings

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)
    discovered_pipes: set[str] = set()
    candidate_procs: set[str] = set()

    if target_path.is_file() and target_path.suffix.lower() == ".exe":
        candidate_procs.add(target_path.name)

    for rec in scan_ctx.files:
        if rec.ext.lower() == ".exe":
            candidate_procs.add(rec.path.name)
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
            pipe_leaf = m.group(1).decode("ascii", errors="ignore")
            discovered_pipes.add("\\\\.\\pipe\\" + pipe_leaf)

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

    procmon_data = parse_procmon_pipe_events(procmon_csv, target_process_names=candidate_procs)
    procmon_pipes = set(procmon_data["correlated_pipes"].keys())

    all_pipes = discovered_pipes | set(live_matches) | procmon_pipes
    if all_pipes:
        active_confirmed = bool(live_matches or procmon_pipes)
        findings.append(
            Finding(
                check_id="TCP-IPC-002",
                title=f"Local Named Pipe IPC Channels Identified ({len(all_pipes)} pipe(s))",
                category="Host & Local IPC Surface",
                status=FindingStatus.FAIL if active_confirmed else FindingStatus.OBSERVATION,
                severity=Severity.HIGH if active_confirmed else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary=(
                    "Thick-client communicates over Windows Named Pipes rather than standard TCP sockets. "
                    "Verify pipe DACLs restrict access to the launching user SID and authenticate IPC messages."
                ),
                evidence={
                    "static_pipe_references": sorted(discovered_pipes)[:20],
                    "live_active_pipes": sorted(set(live_matches))[:20],
                    "procmon_correlated_pipes": procmon_data["correlated_pipes"],
                    "procmon_sample_events": procmon_data["events"][:15],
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
