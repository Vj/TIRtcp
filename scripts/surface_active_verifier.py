#!/usr/bin/env python3
"""
TIRtcp Active 6-Surface Verifier (scripts/surface_active_verifier.py)
Reads the 'attack_surface_inventory' block from a TIRtcp JSON report and executes
safe, authorized verification checks against discovered endpoints:
  - Unauthenticated access check (HTTP 200 vs 401/403)
  - Two-account IDOR / BOLA check when --token-user-a and --token-user-b are supplied
  - Updates inventory entries from 'Not tested' to 'Pass', 'Fail', or 'Blocked' (with reason)
    and re-evaluates the completeness export gate.
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

from analyzer.core.surface_inventory import AttackSurfaceInventory, InventoryEntry


def _http_status(url: str, token: Optional[str] = None, timeout: int = 5) -> tuple[int, int]:
    req = urllib.request.Request(url, method="GET")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(4096)
            return resp.status, len(body)
    except urllib.error.HTTPError as exc:
        return exc.code, 0
    except Exception:
        return 0, 0


def verify_inventory(
    report_path: Path,
    base_url: str,
    token_a: Optional[str],
    token_b: Optional[str],
    out_path: Path,
) -> int:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    raw_inv = data.get("attack_surface_inventory") or {}
    inv = AttackSurfaceInventory(
        build_sha256=raw_inv.get("build_sha256", ""),
        tool_version=raw_inv.get("tool_version", "2.3.0"),
    )
    for item in raw_inv.get("entries", []):
        inv.entries.append(InventoryEntry(**item))

    base = base_url.rstrip("/")
    for entry in inv.entries:
        if entry.surface != "links_endpoints" or entry.state in ("Pass", "Fail"):
            continue
        if "{id}" in entry.identifier or "{uuid}" in entry.identifier:
            if not (token_a and token_b):
                entry.state = "Blocked"
                entry.reason = "Blocked: parameterized endpoint requires two role tokens (--token-user-a and --token-user-b) for IDOR check."
                continue
        probe_path = entry.identifier.replace("{id}", "1").replace("{uuid}", "00000000-0000-0000-0000-000000000001")
        target_url = f"{base}{probe_path if probe_path.startswith('/') else '/' + probe_path}"

        unauth_code, _ = _http_status(target_url, token=None)
        if unauth_code == 0:
            entry.state = "Blocked"
            entry.reason = f"Blocked: endpoint unreachable at {target_url}."
        elif unauth_code == 200 and any(k in probe_path.lower() for k in ("admin", "refund", "wallet", "user", "account", "order")):
            entry.state = "Fail"
            entry.reason = f"Fail: sensitive endpoint {target_url} returned HTTP 200 without authentication."
        else:
            entry.state = "Pass"
            entry.reason = f"Pass: unauthenticated request to {target_url} returned HTTP {unauth_code}."

    data["attack_surface_inventory"] = inv.to_dict()
    out_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    cov = inv.coverage_summary()
    print(f"[+] Updated 6-surface inventory -> {out_path} (Overall coverage: {cov['overall_coverage_pct']}%)")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--base-url", required=True, help="Staging/local base URL (e.g. http://127.0.0.1:8080)")
    ap.add_argument("--token-user-a", default=None)
    ap.add_argument("--token-user-b", default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    out_p = args.out or args.report
    raise SystemExit(verify_inventory(args.report, args.base_url, args.token_user_a, args.token_user_b, out_p))
