#!/usr/bin/env python3
"""
TIRtcp Safe Benign Marker-DLL Sideloading Proof Harness (scripts/dll_canary_proof.py)
Addresses T1574.001 (DLL Search-Order Hijacking & Signed-Binary Sideloading):
  - Safely verifies whether an authorized target executable loads an unsigned DLL
    placed in a writable application/working directory without executing harmful code.
  - Emits a machine-readable JSON proof artifact (tirtcp_dll_canary_proof.json) and
    cleans up the temporary marker DLL immediately after the check.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from pathlib import Path

# Minimal valid x64 PE DLL header stub (non-destructive marker for load-attempt detection)
MINIMAL_MARKER_STUB = b"MZ\x90\x00" + (b"\x00" * 60) + b"PE\x00\x00\x64\x86" + (b"\x00" * 240)


def run_canary_check(target_exe: Path, candidate_dll_name: str, test_dir: Path, out_json: Path) -> int:
    test_dir.mkdir(parents=True, exist_ok=True)
    canary_path = test_dir / candidate_dll_name
    result = {
        "target_exe": str(target_exe),
        "canary_dll": str(canary_path),
        "writable_dir": os.access(str(test_dir), os.W_OK),
        "load_attempted_or_blocked": "not_run",
        "notes": "",
    }

    if not target_exe.exists():
        result["notes"] = "Target executable not found."
        out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return 2

    try:
        canary_path.write_bytes(MINIMAL_MARKER_STUB)
        if os.name == "nt":
            try:
                proc = subprocess.Popen([str(target_exe)], cwd=str(test_dir))
            except OSError as exc:
                result["load_attempted_or_blocked"] = "INVALID_TEST_IMAGE_OR_BLOCKED"
                result["notes"] = f"OS loader rejected executable launch: {exc}"
                proc = None
            if proc is not None:
                time.sleep(2)
                rc = proc.poll()
            else:
                rc = -1
            # Status 0xC000007B / 0xC000012F (STATUS_INVALID_IMAGE_FORMAT) proves Windows loader attempted to load our canary DLL!
            if rc in (0xC000007B, 0xC000012F, -1073741701, -1073741777):
                result["load_attempted_or_blocked"] = "CONFIRMED_SEARCH_ORDER_LOAD"
                result["notes"] = f"Windows loader attempted to map canary DLL from {test_dir} (exit code {hex(rc & 0xFFFFFFFF)})."
            else:
                result["load_attempted_or_blocked"] = "SAFE_OR_NOT_LOADED"
                result["notes"] = f"Target did not fault on canary stub (poll={rc}); verify with Procmon if needed."
            if proc is not None and rc is None:
                proc.terminate()
        else:
            result["load_attempted_or_blocked"] = "SKIPPED_NON_WINDOWS"
            result["notes"] = "Live PE loader check requires Windows host."
    finally:
        if canary_path.exists():
            canary_path.unlink(missing_ok=True)

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"[+] DLL Canary Proof -> {out_json} ({result['load_attempted_or_blocked']})")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--exe", type=Path, required=True)
    ap.add_argument("--dll-name", required=True, help="Candidate missing DLL name (e.g. version.dll, libcares-2.dll)")
    ap.add_argument("--dir", type=Path, required=True, help="Writable directory to test DLL search order")
    ap.add_argument("--out", type=Path, default=Path("reports/tirtcp_dll_canary_proof.json"))
    args = ap.parse_args()
    raise SystemExit(run_canary_check(args.exe, args.dll_name, args.dir, args.out))
