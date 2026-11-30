from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

TOKEN_KEY_RE = re.compile(r"(token|auth|session|jwt)", re.IGNORECASE)


def _load_playwright():
    try:
        from playwright.sync_api import sync_playwright
        return sync_playwright
    except ImportError:
        print(
            "[!] Playwright is not installed. Run:\n"
            "    pip install playwright\n"
            "    playwright install chromium",
            file=sys.stderr,
        )
        sys.exit(2)


def _login_ui(page, username: str, password: str) -> None:
    """Open the Sign In modal if visible and submit credentials."""
    sign_in_btn = page.locator("button:has-text('SIGN IN'), a:has-text('SIGN IN')").first
    if sign_in_btn.is_visible():
        sign_in_btn.click()
        page.wait_for_timeout(400)

    user_input = page.locator("input[name='username'], input[placeholder*='user' i], input[type='text']").first
    pass_input = page.locator("input[name='password'], input[type='password']").first
    user_input.fill(username)
    pass_input.fill(password)

    submit_btn = page.locator("button:has-text('SIGN IN'), button[type='submit']").last
    submit_btn.click()
    page.wait_for_timeout(1000)


def _logout_ui(page) -> bool:
    """Click the Log out button if present."""
    logout_btn = page.locator("button:has-text('Log out'), a:has-text('Log out'), button:has-text('Logout')").first
    if logout_btn.is_visible():
        logout_btn.click()
        page.wait_for_timeout(800)
        return True
    return False


def run_browser_session_audit(
    base_url: str,
    user_a: str,
    pass_a: str,
    user_b: str,
    pass_b: str,
    out_dir: Path,
    headless: bool = True,
) -> Dict[str, Any]:
    sync_playwright = _load_playwright()
    out_dir.mkdir(parents=True, exist_ok=True)
    findings: List[Dict[str, Any]] = []
    url = base_url.rstrip("/")

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless)
        context = browser.new_context(viewport={"width": 1366, "height": 860})
        page = context.new_page()

        # 1. Open app & log in as User A
        page.goto(url, wait_until="networkidle", timeout=15000)
        _login_ui(page, user_a, pass_a)

        # Inspect live window.localStorage (TB2-14)
        ls_user_a: Dict[str, str] = page.evaluate("() => Object.assign({}, window.localStorage)")
        token_keys_a = {k: v for k, v in ls_user_a.items() if TOKEN_KEY_RE.search(k)}
        shot_a = out_dir / "tb2_14_user_a_logged_in.png"
        page.screenshot(path=str(shot_a), full_page=True)

        if token_keys_a:
            findings.append(
                {
                    "check_id": "TCP-WEB-STOR-002",
                    "ref": "TB2-14",
                    "title": "Authentication Token Stored in Browser Local Storage (Live Verified)",
                    "status": "Fail",
                    "severity": "Medium",
                    "cwe": "CWE-922",
                    "cvss": 5.4,
                    "affected_asset": url,
                    "summary": f"Live browser inspection found token key(s) {sorted(token_keys_a.keys())} in window.localStorage.",
                    "evidence": {
                        "local_storage_keys": sorted(token_keys_a.keys()),
                        "token_lengths": {k: len(v) for k, v in token_keys_a.items()},
                        "screenshot": str(shot_a),
                    },
                    "remediation": "Move session tokens to Secure, HttpOnly, SameSite cookies and enforce CSP.",
                }
            )

        # 2. Check Wallet page as User A, then log out (TB2-15)
        wallet_link = page.locator("a:has-text('Wallet'), button:has-text('Wallet')").first
        user_a_wallet_text = ""
        if wallet_link.is_visible():
            wallet_link.click()
            page.wait_for_timeout(700)
            user_a_wallet_text = page.inner_text("body")

        logged_out = _logout_ui(page)
        ls_after_logout: Dict[str, str] = page.evaluate("() => Object.assign({}, window.localStorage)")
        lingering_keys = [k for k in token_keys_a if k in ls_after_logout and ls_after_logout[k] == token_keys_a[k]]

        # 3. Log in as User B and inspect Wallet / DOM state
        _login_ui(page, user_b, pass_b)
        ls_user_b: Dict[str, str] = page.evaluate("() => Object.assign({}, window.localStorage)")
        if wallet_link.is_visible():
            wallet_link.click()
            page.wait_for_timeout(500)
        shot_b = out_dir / "tb2_15_user_b_wallet_after_switch.png"
        page.screenshot(path=str(shot_b), full_page=True)
        user_b_body = page.inner_text("body")

        stale_user_a_ref = (user_a.lower() in user_b_body.lower()) and (user_a.lower() != user_b.lower())
        if lingering_keys or stale_user_a_ref:
            findings.append(
                {
                    "check_id": "TCP-WEB-STATE-003",
                    "ref": "TB2-15",
                    "title": "Client-Side Session State / Token Not Cleared Cleanly Across Logout (Live Verified)",
                    "status": "Fail",
                    "severity": "Medium",
                    "cwe": "CWE-613",
                    "cvss": 5.9,
                    "affected_asset": url,
                    "summary": "Live browser session switch detected lingering localStorage token(s) or stale previous-user UI state.",
                    "evidence": {
                        "logout_button_clicked": logged_out,
                        "lingering_token_keys_after_logout": lingering_keys,
                        "stale_user_a_text_in_user_b_dom": stale_user_a_ref,
                        "user_b_local_storage_keys": sorted(ls_user_b.keys()),
                        "screenshot": str(shot_b),
                    },
                    "remediation": "Synchronously clear localStorage and reset all client-side user/wallet state on logout.",
                }
            )

        browser.close()

    report = {
        "tool": "TIRtcp Browser Session Audit",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "target_url": url,
        "findings_count": len(findings),
        "findings": findings,
    }
    report_path = out_dir / "browser_session_findings.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[+] Browser session audit complete -> {report_path} (Findings: {len(findings)})")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Live Playwright audit for TB2-14 (localStorage) & TB2-15 (logout state).")
    parser.add_argument("--url", required=True, help="Running local web URL (e.g., http://127.0.0.1:47823)")
    parser.add_argument("--user-a", required=True, help="First authorized test account username")
    parser.add_argument("--pass-a", required=True, help="First authorized test account password")
    parser.add_argument("--user-b", required=True, help="Second authorized test account username")
    parser.add_argument("--pass-b", required=True, help="Second authorized test account password")
    parser.add_argument("--out", default="reports/browser_session_audit", help="Output directory for JSON and screenshots")
    parser.add_argument("--headed", action="store_true", help="Show the browser window while running")
    args = parser.parse_args()

    run_browser_session_audit(
        base_url=args.url,
        user_a=args.user_a,
        pass_a=args.pass_a,
        user_b=args.user_b,
        pass_b=args.pass_b,
        out_dir=Path(args.out),
        headless=not args.headed,
    )


if __name__ == "__main__":
    main()
