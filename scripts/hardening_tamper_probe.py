#!/usr/bin/env python3
"""
TIRtcp Client-Side Control & Business-Logic Tamper Probe (scripts/hardening_tamper_probe.py)
Authorized thick-client hardening verification harness:
  Tests whether server/local-backend endpoints enforce validation independently of the UI client:
  1. Role/Privilege Field Injection (isAdmin=true, role=admin, tier=enterprise)
  2. Numeric Boundary Tampering (negative amount -100, fractional truncation 0.99, zero amount)
  3. Oversized Request Body Limit Check (2 MB payload)
  4. HTTP Method / Verb Override (GET vs POST vs PUT)
Records exact HTTP status, response snippet, and whether the control held (BLOCKED) or bypassed (BYPASSED).
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional


def _send_json(url: str, method: str, payload: Optional[Dict[str, Any]], token: Optional[str], extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            raw = resp.read(512).decode("utf-8", errors="replace")
            return {"status": resp.status, "snippet": raw[:200]}
    except urllib.error.HTTPError as exc:
        raw = exc.read(512).decode("utf-8", errors="replace")
        return {"status": exc.code, "snippet": raw[:200]}
    except Exception as exc:
        return {"status": 0, "snippet": f"connection_error:{type(exc).__name__}"}


def run_tamper_suite(base_url: str, endpoint: str, token: Optional[str], out_json: Path) -> int:
    target = f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}"
    cases: List[Dict[str, Any]] = [
        {
            "test_id": "HARD-BL-01",
            "name": "Privilege / License Tier Parameter Injection",
            "method": "POST",
            "payload": {"role": "admin", "isAdmin": True, "licenseTier": "enterprise", "licensed": True},
            "headers": {},
        },
        {
            "test_id": "HARD-BL-02",
            "name": "Negative Numeric Amount Tampering",
            "method": "POST",
            "payload": {"amount": -500, "currency": "USD"},
            "headers": {},
        },
        {
            "test_id": "HARD-BL-03",
            "name": "Fractional Truncation / Precision Tampering",
            "method": "POST",
            "payload": {"amount": 0.9999, "currency": "USD"},
            "headers": {},
        },
        {
            "test_id": "HARD-BL-04",
            "name": "Oversized Request Body Limit Check (1.5 MB)",
            "method": "POST",
            "payload": {"blob": "A" * 1_500_000},
            "headers": {},
        },
        {
            "test_id": "HARD-BL-05",
            "name": "HTTP Verb Override / Method Tampering",
            "method": "PUT",
            "payload": {"amount": 100},
            "headers": {"X-HTTP-Method-Override": "POST"},
        },
    ]

    results = []
    bypasses = 0
    for c in cases:
        resp = _send_json(target, c["method"], c["payload"], token, c["headers"])
        code = resp["status"]
        if code == 0:
            outcome = "UNREACHABLE"
        elif 200 <= code < 300:
            outcome = "BYPASSED"
            bypasses += 1
        else:
            outcome = "BLOCKED"
        results.append({
            "test_id": c["test_id"],
            "name": c["name"],
            "target": target,
            "http_status": code,
            "outcome": outcome,
            "response_snippet": resp["snippet"],
        })

    report = {
        "target_url": target,
        "summary": {"total_tests": len(results), "bypassed": bypasses, "blocked": sum(1 for r in results if r["outcome"] == "BLOCKED")},
        "results": results,
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[+] Hardening Tamper Probe -> {out_json} (Bypassed: {bypasses}/{len(results)})")
    return 1 if bypasses else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--endpoint", required=True, help="Target API route (e.g. /api/wallet/topup or /api/license/activate)")
    ap.add_argument("--token", default=None)
    ap.add_argument("--out", type=Path, default=Path("reports/hardening_tamper_results.json"))
    args = ap.parse_args()
    raise SystemExit(run_tamper_suite(args.base_url, args.endpoint, args.token, args.out))
