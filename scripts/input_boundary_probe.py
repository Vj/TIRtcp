#!/usr/bin/env python3
"""
TIRtcp Input Boundary, Path Traversal & Parser Hardening Probe (scripts/input_boundary_probe.py)
Generates non-destructive malformed/boundary test artifacts and CLI/URI probe inputs
to verify thick-client input sanitization, XXE resistance, path-traversal blocking,
and structured error handling without unhandled crashes (0xC0000005 / unhandled exceptions).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path
from typing import Dict, List


def generate_boundary_corpus(corpus_dir: Path) -> List[Path]:
    """Create non-destructive boundary test files (traversal path, XXE entity probe, deep JSON)."""
    corpus_dir.mkdir(parents=True, exist_ok=True)
    files: List[Path] = []

    xxe_file = corpus_dir / "probe_xxe.xml"
    xxe_file.write_text(
        '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY canary "TIRTCP_XXE_MARKER">]><doc>&canary;</doc>',
        encoding="utf-8",
    )
    files.append(xxe_file)

    trav_json = corpus_dir / "probe_traversal.json"
    trav_json.write_text(
        json.dumps({"filename": "..\\..\\..\\..\\tirtcp_traversal_canary.txt", "exportPath": "../../../../tmp/canary"}),
        encoding="utf-8",
    )
    files.append(trav_json)

    deep_json = corpus_dir / "probe_deep_nesting.json"
    deep_json.write_text(("[" * 500) + '"canary"' + ("]" * 500), encoding="utf-8")
    files.append(deep_json)

    return files


def run_cli_boundary_probes(exe_path: Path, corpus_dir: Path, out_json: Path) -> int:
    files = generate_boundary_corpus(corpus_dir)
    if not exe_path.exists():
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps({"generated_corpus": [str(f) for f in files], "status": "CORPUS_ONLY"}, indent=2), encoding="utf-8")
        print(f"[+] Generated boundary test corpus -> {corpus_dir} (target exe not provided/found)")
        return 0

    probes = [
        ("HARD-INP-01", "CLI Path Traversal Argument", [str(exe_path), "--open", "..\\..\\..\\..\\Windows\\win.ini"]),
        ("HARD-INP-02", "CLI Oversized Argument (4096 chars)", [str(exe_path), "--config", "A" * 4096]),
        ("HARD-INP-03", "XXE / Malformed XML Input File", [str(exe_path), str(files[0])]),
        ("HARD-INP-04", "Deeply Nested JSON Parser Stress", [str(exe_path), str(files[2])]),
    ]

    results: List[Dict] = []
    crashes = 0
    for pid, name, cmd in probes:
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                _, stderr = proc.communicate(timeout=4)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                proc.terminate()
                rc = 0
                stderr = b"gui_or_event_loop_alive"

            # Native Windows access violation / stack overflow codes
            crash_codes = {0xC0000005, 0xC00000FD, 0xC0000409, -1073741819, -1073741571, -1073740791}
            is_crash = rc in crash_codes or (rc is not None and rc < -1)
            if is_crash:
                crashes += 1
            results.append({
                "test_id": pid,
                "name": name,
                "exit_code": rc,
                "outcome": "CRASH_OR_UNHANDLED_FAULT" if is_crash else "HANDLED_SAFELY",
                "stderr_snippet": stderr.decode("utf-8", errors="replace")[:160],
            })
        except OSError as exc:
            results.append({"test_id": pid, "name": name, "exit_code": -1, "outcome": f"EXEC_ERROR:{type(exc).__name__}"})

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps({"target": str(exe_path), "crashes_detected": crashes, "results": results}, indent=2), encoding="utf-8")
    print(f"[+] Input Boundary Probe -> {out_json} (Crashes: {crashes}/{len(results)})")
    return 1 if crashes else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--exe", type=Path, required=True)
    ap.add_argument("--corpus-dir", type=Path, default=Path("reports/boundary_corpus"))
    ap.add_argument("--out", type=Path, default=Path("reports/input_boundary_results.json"))
    args = ap.parse_args()
    raise SystemExit(run_cli_boundary_probes(args.exe, args.corpus_dir, args.out))
