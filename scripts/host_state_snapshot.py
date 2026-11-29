#!/usr/bin/env python3
"""
TIRtcp Before/After Host Storage, Registry & Named Pipe State Diff (scripts/host_state_snapshot.py)
Captures lightweight snapshots of target AppData/ProgramData/Temp folders, HKCU Run/Software keys,
and active Windows Named Pipes before launch, after logout, and after uninstall to prove:
  - What sensitive files/tokens remain on disk after logout or uninstall
  - Which new Named Pipes or registry entries were created by the client
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List


def _hash_small_file(p: Path) -> str:
    try:
        if p.stat().st_size > 2_000_000:
            return f"size:{p.stat().st_size}"
        return hashlib.sha256(p.read_bytes()).hexdigest()[:16]
    except OSError:
        return "unreadable"


def take_snapshot(watch_dirs: List[Path], keyword: str, out_json: Path) -> Dict:
    files_map: Dict[str, str] = {}
    for d in watch_dirs:
        if not d.exists():
            continue
        for f in d.rglob("*"):
            if f.is_file():
                files_map[str(f)] = _hash_small_file(f)

    pipes: List[str] = []
    if os.name == "nt":
        try:
            for name in os.listdir(r"\\.\pipe"):
                if not keyword or keyword.lower() in name.lower():
                    pipes.append(f"\\\\.\\pipe\\{name}")
        except OSError:
            pass

    reg_keys: List[str] = []
    if os.name == "nt" and keyword:
        try:
            import winreg  # type: ignore

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software") as root:
                idx = 0
                while True:
                    try:
                        sub = winreg.EnumKey(root, idx)
                        idx += 1
                        if keyword.lower() in sub.lower():
                            reg_keys.append(f"HKCU\\Software\\{sub}")
                    except OSError:
                        break
        except Exception:
            pass

    snap = {
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "keyword": keyword,
        "files": files_map,
        "named_pipes": sorted(pipes),
        "registry_keys": sorted(reg_keys),
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(snap, indent=2), encoding="utf-8")
    print(f"[+] Snapshot saved -> {out_json} ({len(files_map)} file(s), {len(pipes)} pipe(s), {len(reg_keys)} reg key(s))")
    return snap


def diff_snapshots(before_path: Path, after_path: Path, out_diff: Path) -> Dict:
    b = json.loads(before_path.read_text(encoding="utf-8"))
    a = json.loads(after_path.read_text(encoding="utf-8"))

    b_files = b.get("files", {})
    a_files = a.get("files", {})

    created_files = sorted(set(a_files) - set(b_files))
    modified_files = sorted(k for k in (set(a_files) & set(b_files)) if a_files[k] != b_files[k])
    created_pipes = sorted(set(a.get("named_pipes", [])) - set(b.get("named_pipes", [])))
    created_reg = sorted(set(a.get("registry_keys", [])) - set(b.get("registry_keys", [])))

    diff = {
        "before": str(before_path),
        "after": str(after_path),
        "residual_or_created_files": created_files,
        "modified_files": modified_files,
        "new_named_pipes": created_pipes,
        "new_registry_keys": created_reg,
    }
    out_diff.parent.mkdir(parents=True, exist_ok=True)
    out_diff.write_text(json.dumps(diff, indent=2), encoding="utf-8")
    print(
        f"[+] State Diff -> {out_diff} "
        f"(Created/Residual files: {len(created_files)}, Modified: {len(modified_files)}, "
        f"New pipes: {len(created_pipes)}, New reg keys: {len(created_reg)})"
    )
    return diff


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("snap")
    p_snap.add_argument("--dir", type=Path, action="append", default=[])
    p_snap.add_argument("--keyword", default="")
    p_snap.add_argument("--out", type=Path, required=True)

    p_diff = sub.add_parser("diff")
    p_diff.add_argument("--before", type=Path, required=True)
    p_diff.add_argument("--after", type=Path, required=True)
    p_diff.add_argument("--out", type=Path, required=True)

    args = ap.parse_args()
    if args.cmd == "snap":
        take_snapshot(args.dir, args.keyword, args.out)
    else:
        diff_snapshots(args.before, args.after, args.out)
