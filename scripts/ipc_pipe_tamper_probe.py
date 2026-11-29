#!/usr/bin/env python3
"""
TIRtcp Windows Named Pipe & Local IPC Bypass Probe (scripts/ipc_pipe_tamper_probe.py)
Authorized thick-client hardening verification harness for IPC-driven desktop apps:
  1. Tests whether an active Windows Named Pipe accepts unauthenticated client connections
     from the current user session without an IPC handshake/token.
  2. Sends benign JSON-RPC / command-probe payloads (ping, get_status, admin_elevate_probe,
     path_traversal_probe) and records exact pipe responses or access-denied blocks.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any, Dict, List

PROBE_MESSAGES = [
    ("HARD-IPC-01", "Unauthenticated JSON-RPC Status/Ping Probe", '{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}\n'),
    ("HARD-IPC-02", "Unauthenticated Admin/License Action Probe", '{"jsonrpc":"2.0","id":2,"method":"activateLicense","params":{"tier":"enterprise","bypass":true}}\n'),
    ("HARD-IPC-03", "IPC Path Traversal Parameter Probe", '{"jsonrpc":"2.0","id":3,"method":"openFile","params":{"path":"..\\\\..\\\\..\\\\..\\\\Windows\\\\win.ini"}}\n'),
]


def run_pipe_probes(pipe_name: str, out_json: Path) -> int:
    full_pipe = pipe_name if pipe_name.startswith(r"\\.\pipe\\") else f"\\\\.\\pipe\\{pipe_name}"
    results: List[Dict[str, Any]] = []
    bypasses = 0

    if os.name != "nt":
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps({"pipe": full_pipe, "status": "SKIPPED_NON_WINDOWS", "results": []}, indent=2), encoding="utf-8")
        print(f"[!] Named Pipe probe skipped on non-Windows host -> {out_json}")
        return 0

    for tid, name, msg in PROBE_MESSAGES:
        try:
            with open(full_pipe, "r+b", buffering=0) as pf:
                pf.write(msg.encode("utf-8"))
                pf.flush()
                # Attempt bounded read if server replies synchronously
                reply = b""
                try:
                    import msvcrt  # type: ignore
                    if msvcrt.kbhit() or True:
                        reply = pf.read(256)
                except Exception:
                    pass
                bypasses += 1
                results.append({
                    "test_id": tid,
                    "name": name,
                    "pipe": full_pipe,
                    "outcome": "CONNECTED_AND_ACCEPTED_WRITE",
                    "response_preview": reply.decode("utf-8", errors="replace")[:160],
                })
        except PermissionError as exc:
            results.append({
                "test_id": tid,
                "name": name,
                "pipe": full_pipe,
                "outcome": "BLOCKED_ACCESS_DENIED",
                "detail": str(exc),
            })
        except FileNotFoundError:
            results.append({
                "test_id": tid,
                "name": name,
                "pipe": full_pipe,
                "outcome": "PIPE_NOT_ACTIVE",
                "detail": "Named Pipe not listening.",
            })
        except OSError as exc:
            results.append({
                "test_id": tid,
                "name": name,
                "pipe": full_pipe,
                "outcome": f"OS_ERROR:{type(exc).__name__}",
                "detail": str(exc),
            })

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps({"pipe": full_pipe, "bypasses_or_open_writes": bypasses, "results": results}, indent=2), encoding="utf-8")
    print(f"[+] Named Pipe IPC Probe -> {out_json} (Open/Accepted writes: {bypasses}/{len(results)})")
    return 1 if bypasses else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pipe", required=True, help="Named Pipe name (e.g. ModernPaint_IPC_v1 or \\\\.\\pipe\\ModernPaint_IPC_v1)")
    ap.add_argument("--out", type=Path, default=Path("reports/ipc_pipe_tamper_results.json"))
    args = ap.parse_args()
    raise SystemExit(run_pipe_probes(args.pipe, args.out))
