#!/usr/bin/env python3
"""
TIRtcp Session Replay, Device-Binding & Privilege-Escalation Probe (scripts/session_hardening_probe.py)
Verifies session-theft resistance and authorization boundaries:
  1. Cross-Device / Altered User-Agent & X-Device-ID Token Replay
  2. Vertical Privilege Escalation (low-priv User-A token calling admin endpoint)
  3. Horizontal IDOR Check (User-A token accessing User-B resource ID)
  4. Post-Logout Token Invalidation Check (replaying token after calling logout endpoint)
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Optional


def _req(url: str, method: str = "GET", token: Optional[str] = None, headers: Optional[Dict[str, str]] = None) -> int:
    r = urllib.request.Request(url, method=method)
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception:
        return 0


def run_session_probes(
    base_url: str,
    profile_path: str,
    admin_path: str,
    logout_path: str,
    token_a: str,
    user_b_path: Optional[str],
    out_json: Path,
) -> int:
    base = base_url.rstrip("/")
    checks = []
    bypasses = 0

    # 1. Device-binding / User-Agent mismatch replay
    st_replay = _req(
        f"{base}/{profile_path.lstrip('/')}",
        token=token_a,
        headers={"User-Agent": "TIRtcp-Foreign-Host/1.0", "X-Device-ID": "00000000-foreign-device"},
    )
    checks.append({
        "test_id": "HARD-SESS-01",
        "name": "Cross-Device / Foreign Fingerprint Token Replay",
        "http_status": st_replay,
        "outcome": "BYPASSED_NO_DEVICE_BINDING" if st_replay == 200 else "BLOCKED_OR_UNREACHABLE",
    })
    if st_replay == 200:
        bypasses += 1

    # 2. Vertical privilege escalation
    st_admin = _req(f"{base}/{admin_path.lstrip('/')}", token=token_a)
    checks.append({
        "test_id": "HARD-SESS-02",
        "name": "Low-Privilege Token Access to Administrative Route",
        "http_status": st_admin,
        "outcome": "BYPASSED_PRIV_ESC" if st_admin == 200 else "BLOCKED_OR_UNREACHABLE",
    })
    if st_admin == 200:
        bypasses += 1

    # 3. Horizontal IDOR check
    if user_b_path:
        st_idor = _req(f"{base}/{user_b_path.lstrip('/')}", token=token_a)
        checks.append({
            "test_id": "HARD-SESS-03",
            "name": "Horizontal IDOR (User-A Token Accessing User-B Resource)",
            "http_status": st_idor,
            "outcome": "BYPASSED_IDOR" if st_idor == 200 else "BLOCKED_OR_UNREACHABLE",
        })
        if st_idor == 200:
            bypasses += 1

    # 4. Post-logout token revocation check
    if logout_path:
        _req(f"{base}/{logout_path.lstrip('/')}", method="POST", token=token_a)
        st_post = _req(f"{base}/{profile_path.lstrip('/')}", token=token_a)
        checks.append({
            "test_id": "HARD-SESS-04",
            "name": "Post-Logout Session Token Revocation",
            "http_status": st_post,
            "outcome": "BYPASSED_TOKEN_STILL_ACTIVE" if st_post == 200 else "BLOCKED_OR_UNREACHABLE",
        })
        if st_post == 200:
            bypasses += 1

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps({"base_url": base, "bypasses_detected": bypasses, "checks": checks}, indent=2), encoding="utf-8")
    print(f"[+] Session Hardening Probe -> {out_json} (Bypasses: {bypasses}/{len(checks)})")
    return 1 if bypasses else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--profile-path", default="/api/profile")
    ap.add_argument("--admin-path", default="/api/admin/refund")
    ap.add_argument("--logout-path", default="")
    ap.add_argument("--token-user-a", required=True)
    ap.add_argument("--user-b-path", default="")
    ap.add_argument("--out", type=Path, default=Path("reports/session_hardening_results.json"))
    args = ap.parse_args()
    raise SystemExit(run_session_probes(args.base_url, args.profile_path, args.admin_path, args.logout_path, args.token_user_a, args.user_b_path or None, args.out))
