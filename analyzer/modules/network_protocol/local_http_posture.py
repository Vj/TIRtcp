from __future__ import annotations

import json
from pathlib import Path
import html
import hashlib
import base64
import math
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

SECURITY_HEADERS: List[Tuple[str, str, str, Severity, str, float, str]] = [
    ("Content-Security-Policy", "TCP-WEB-CSP-001", "TB2-006", Severity.MEDIUM, "CWE-693", 5.3, "Configure a restrictive Content-Security-Policy header without unsafe-inline or unsafe-eval."),
    ("X-Frame-Options", "TCP-WEB-XFO-001", "TB2-007", Severity.LOW, "CWE-1021", 4.3, "Set X-Frame-Options to DENY or SAMEORIGIN and define CSP frame-ancestors."),
    ("X-Content-Type-Options", "TCP-WEB-XCTO-001", "TB2-008", Severity.LOW, "CWE-693", 3.7, "Set X-Content-Type-Options: nosniff."),
    ("Referrer-Policy", "TCP-WEB-REF-001", "TB2-009", Severity.INFO, "CWE-200", 3.1, "Configure Referrer-Policy (e.g., strict-origin-when-cross-origin)."),
    ("Permissions-Policy", "TCP-WEB-PERM-001", "TB2-010", Severity.INFO, "CWE-693", 3.1, "Restrict unused browser features via Permissions-Policy."),
    ("Cross-Origin-Opener-Policy", "TCP-WEB-COOP-001", "TB2-011", Severity.INFO, "CWE-346", 3.1, "Set Cross-Origin-Opener-Policy: same-origin where appropriate."),
    ("Cross-Origin-Resource-Policy", "TCP-WEB-CORP-001", "TB2-012", Severity.INFO, "CWE-346", 3.1, "Set Cross-Origin-Resource-Policy: same-origin or same-site."),
    ("Cross-Origin-Embedder-Policy", "TCP-WEB-COEP-001", "TB2-013", Severity.INFO, "CWE-346", 3.1, "Set Cross-Origin-Embedder-Policy if cross-origin isolation is required."),
]

SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\x22\x27]([^\x22\x27]+)[\x22\x27]", re.IGNORECASE)
API_ROUTE_RE = re.compile(r"[\x22\x27`](/api/[A-Za-z0-9_/-]{1,64})[\x22\x27`?]")
LOCALSTORAGE_LITERAL_RE = re.compile(
    r"(?:localStorage|sessionStorage)\.(?:setItem\s*\(\s*[\x22\x27]([^\x22\x27]*(?:token|auth|session|jwt)[^\x22\x27]*)[\x22\x27]|([A-Za-z0-9_]*(?:token|auth|session|jwt)[A-Za-z0-9_]*)\s*=)",
    re.IGNORECASE,
)
LOCALSTORAGE_BRACKET_RE = re.compile(
    r"(?:localStorage|sessionStorage)\[\s*[\x22\x27]([^\x22\x27]*(?:token|auth|session|jwt)[^\x22\x27]*)[\x22\x27]\s*\]\s*=",
    re.IGNORECASE,
)
JS_KEY_CONST_RE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[\x22\x27]([^\x22\x27]*(?:token|auth|session|jwt)[^\x22\x27]*)[\x22\x27]",
    re.IGNORECASE,
)
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def discover_process_tcp_ports(process_name: str) -> List[int]:
    """Return listening TCP ports owned by a Windows process name OR any of its child processes."""
    clean = "".join(ch for ch in (process_name or "") if ch.isalnum() or ch in ("_", "-"))
    if not clean:
        return []
    ps = (
        f"$roots = @(Get-Process -Name '{clean}' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id); "
        "if ($roots.Count -gt 0) { "
        "$all = [System.Collections.Generic.HashSet[int]]::new(); "
        "foreach ($r in $roots) { [void]$all.Add([int]$r) }; "
        "$procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue; "
        "$changed = $true; "
        "while ($changed) { $changed = $false; foreach ($p in $procs) { "
        "if ($all.Contains([int]$p.ParentProcessId) -and -not $all.Contains([int]$p.ProcessId)) { "
        "[void]$all.Add([int]$p.ProcessId); $changed = $true } } }; "
        "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
        "Where-Object { $all.Contains([int]$_.OwningProcess) } | "
        "Select-Object -ExpandProperty LocalPort -Unique }"
    )
    try:
        out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True, timeout=8)
        ports: List[int] = []
        for line in out.splitlines():
            s = line.strip()
            if s.isdigit():
                val = int(s)
                if 1 <= val <= 65535 and val not in ports:
                    ports.append(val)
        return ports
    except Exception:
        return []


def _http_request(
    url: str,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 4.0,
) -> Tuple[int, Dict[str, str], str, float]:
    req_hdrs = dict(headers or {})
    req = urllib.request.Request(url, data=body, headers=req_hdrs, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, raw, elapsed_ms
    except urllib.error.HTTPError as he:
        raw = ""
        try:
            raw = he.read().decode("utf-8", errors="replace")
        except OSError:
            raw = ""
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return he.code, {k.lower(): v for k, v in he.headers.items()}, raw, elapsed_ms


def _http_json(
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 4.0,
) -> Tuple[int, Dict[str, str], str, float]:
    body = json.dumps(payload).encode("utf-8")
    req_hdrs = {"Content-Type": "application/json"}
    if headers:
        req_hdrs.update(headers)
    return _http_request(url, method="POST", body=body, headers=req_hdrs, timeout=timeout)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return round(-sum((value.count(ch) / n) * math.log2(value.count(ch) / n) for ch in set(value)), 3)


def analyze_token_samples(
    tokens: List[str],
    account_tokens: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    """
    Deep structural and entropy analysis across session tokens (TB2-004):
      - Fixed/short length detection
      - Trailing zero byte padding ('0000')
      - Constant character/nibble positions -> effective variable bit-entropy
      - Cross-account shared prefix detection (e.g., process-wide 48-bit prefix)
      - Repeated 8+ char substrings & Shannon entropy
    """
    clean = [t.strip() for t in tokens if isinstance(t, str) and t.strip()]
    if len(clean) < 2:
        return {"sample_count": len(clean), "weak": False, "reasons": []}

    reasons: List[str] = []
    lengths = sorted({len(t) for t in clean})
    trailing_zeros = [t for t in clean if t.endswith("0000")]
    if trailing_zeros:
        reasons.append(f"{len(trailing_zeros)}/{len(clean)} token(s) end with trailing zero bytes ('0000')")

    # Common prefix across all samples
    common_prefix = os.path.commonprefix(clean)
    if len(common_prefix) >= 4:
        reasons.append(f"All {len(clean)} tokens share fixed prefix '{common_prefix}' ({len(common_prefix)} chars)")

    # Cross-account prefix check (proves process-wide / non-user-specific static block)
    cross_account_prefix = ""
    if account_tokens and len(account_tokens) >= 2:
        acct_names = list(account_tokens.keys())
        toks_a = [t.strip() for t in account_tokens[acct_names[0]] if t.strip()]
        toks_b = [t.strip() for t in account_tokens[acct_names[1]] if t.strip()]
        best_cp = ""
        for ta in toks_a:
            for tb in toks_b:
                cp = os.path.commonprefix([ta, tb])
                if len(cp) > len(best_cp):
                    best_cp = cp
        if len(best_cp) >= 6:
            cross_account_prefix = best_cp
            reasons.append(
                f"Cross-account shared token prefix '{best_cp}' ({len(best_cp)} chars) observed across distinct users"
            )

    # Position-by-position invariance (computes effective variable bit-entropy for hex tokens)
    fixed_positions: List[int] = []
    effective_bits: Optional[int] = None
    total_bits: Optional[int] = None
    if len(lengths) == 1:
        tok_len = lengths[0]
        for pos in range(tok_len):
            if len({t[pos] for t in clean}) == 1:
                fixed_positions.append(pos)
        is_hex = all(HEX_RE.match(t) for t in clean)
        bits_per_char = 4 if is_hex else 6
        total_bits = tok_len * bits_per_char
        variable_chars = tok_len - len(fixed_positions)
        effective_bits = variable_chars * bits_per_char
        if len(fixed_positions) >= 4:
            reasons.append(
                f"{len(fixed_positions)}/{tok_len} character positions are constant across all samples "
                f"(effective variable entropy <= {effective_bits}/{total_bits} bits)"
            )

    # Repeated 8-char substrings across distinct tokens
    shared_chunks: set[str] = set()
    for i in range(len(clean)):
        for j in range(i + 1, len(clean)):
            a, b = clean[i], clean[j]
            for k in range(0, max(0, len(a) - 7)):
                sub = a[k : k + 8]
                if sub in b and sub != "00000000":
                    shared_chunks.add(sub)
    if shared_chunks:
        reasons.append(f"Repeated 8-char fragment(s) shared across tokens: {sorted(shared_chunks)[:5]}")

    entropies = [_shannon_entropy(t) for t in clean]
    avg_entropy = round(sum(entropies) / len(entropies), 3)
    if avg_entropy < 3.2:
        reasons.append(f"Low average character Shannon entropy ({avg_entropy} bits/char)")

    return {
        "sample_count": len(clean),
        "token_lengths": lengths,
        "common_prefix": common_prefix,
        "cross_account_prefix": cross_account_prefix,
        "fixed_position_count": len(fixed_positions),
        "effective_variable_bits": effective_bits,
        "total_nominal_bits": total_bits,
        "avg_shannon_entropy": avg_entropy,
        "shared_fragments": sorted(shared_chunks)[:10],
        "trailing_zero_count": len(trailing_zeros),
        "weak": bool(reasons),
        "reasons": reasons,
    }


def _collect_client_bundle(base_url: str, html_body: str, timeout: float = 4.0) -> str:
    chunks = [html_body]
    seen: set[str] = set()
    for src in SCRIPT_SRC_RE.findall(html_body)[:15]:
        full = urllib.parse.urljoin(base_url + "/", src)
        if not full.startswith(base_url) or full in seen:
            continue
        seen.add(full)
        try:
            with urllib.request.urlopen(full, timeout=timeout) as r:
                chunks.append(r.read().decode("utf-8", errors="replace"))
        except Exception:
            continue
    return "\n".join(chunks)


def _extract_storage_token_keys(bundle: str) -> List[str]:
    """Find literal, bracketed, and variable-referenced token keys persisted in Web Storage."""
    found: set[str] = set()
    for m in LOCALSTORAGE_LITERAL_RE.finditer(bundle):
        key = m.group(1) or m.group(2)
        if key:
            found.add(key)
    for m in LOCALSTORAGE_BRACKET_RE.finditer(bundle):
        if m.group(1):
            found.add(m.group(1))
    # Resolve const/let/var TOKEN_KEY = 'mp_shop_token' used in localStorage.setItem(TOKEN_KEY, ...)
    for m in JS_KEY_CONST_RE.finditer(bundle):
        var_name, literal_val = m.group(1), m.group(2)
        if re.search(rf"(?:localStorage|sessionStorage)\.setItem\s*\(\s*{re.escape(var_name)}\b", bundle):
            found.add(literal_val)
    return sorted(found)


def probe_logout_token_invalidation(
    base_url: str,
    token: str,
    protected_endpoints: Optional[List[str]] = None,
    timeout: float = 4.0,
) -> Optional[Finding]:
    """Verify whether a Bearer session token remains accepted server-side after logout (TB2-15)."""
    url = base_url.rstrip("/")
    auth_headers = {"Authorization": f"Bearer {token}", "Origin": url}
    logout_status = None
    for logout_ep in ("/api/logout", "/api/auth/logout"):
        try:
            st, _, _, _ = _http_json(f"{url}{logout_ep}", {}, headers=auth_headers, timeout=timeout)
            if st != 404:
                logout_status = st
                break
        except Exception:
            continue

    candidates = list(dict.fromkeys((protected_endpoints or []) + ["/api/wallet", "/api/me", "/api/profile", "/api/orders", "/api/library"]))
    for ep in candidates:
        try:
            st, _, body, _ = _http_request(f"{url}{ep}", method="GET", headers=auth_headers, timeout=timeout)
            if st == 200 and body.strip():
                # Ensure endpoint actually requires auth (returns 401/403 without token)
                anon_st, _, _, _ = _http_request(f"{url}{ep}", method="GET", headers={"Origin": url}, timeout=timeout)
                if anon_st in (401, 403):
                    return Finding(
                        check_id="TCP-WEB-STATE-002",
                        title="Session Token Not Invalidated Server-Side After Logout (TB2-15)",
                        category="Authentication & Session Management",
                        status=FindingStatus.FAIL,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        affected_asset=f"{url}{ep}",
                        summary=(
                            f"Replaying a logged-out Bearer token against protected endpoint GET {ep} still returned HTTP 200 "
                            f"(unauthenticated returned HTTP {anon_st}) (CWE-613, CVSS 7.1)."
                        ),
                        evidence={
                            "endpoint": f"{url}{ep}",
                            "logout_http_status": logout_status,
                            "replay_http_status": st,
                            "unauth_http_status": anon_st,
                            "cwe": "CWE-613",
                            "cvss": 7.1,
                            "ref": "TB2-15",
                        },
                        remediation="Maintain a server-side session store or token revocation list and invalidate tokens immediately upon logout.",
                    )
        except Exception:
            continue
    return None


def audit_local_http_posture(
    base_url: str,
    active_auth_probe: bool = False,
    check_oversized_login: bool = False,
    timeout: float = 4.0,
) -> List[Finding]:
    """
    Hardened local web & API security audit covering TB2-001 through TB2-15 plus bonus checks:
      - Missing/weak browser security headers (TB2-006..TB2-013)
      - CORS policy absence AND active origin-reflection bypass across / and discovered /api/* routes (TB2-003)
      - Client-side localStorage/sessionStorage token persistence (literal + variable keys) & logout hygiene (TB2-014, TB2-015)
      - Active authorized probes (active_auth_probe=True):
          * Weak & ultra-short password registration policy (TB2-002)
          * Brute-force / rate-limit + response latency progression check (TB2-001)
          * Differential Username Enumeration detection (CWE-204)
          * 2-account session token entropy, cross-account prefix & fixed-bit analysis (TB2-004)
          * Server-side logout token revocation replay (TB2-15)
      - Oversized (~2 MB) whitespace-padded login body test using valid credentials when available (TB2-005)
    """
    url = base_url.rstrip("/")
    findings: List[Finding] = []
    evil_origin = "https://example-attacker.com"

    try:
        _, hdrs, html_body, _ = _http_request(f"{url}/", method="GET", headers={"Origin": evil_origin}, timeout=timeout)
    except urllib.error.URLError as exc:
        return [
            Finding(
                check_id="TCP-WEB-CONN-001",
                title="Local HTTP Endpoint Unreachable During Posture Probe",
                category="Network & Web Posture",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=url,
                summary=f"Could not connect to {url}: {exc.reason}. Ensure the target app and local web listener are active.",
                evidence={"target_url": url, "reason": str(exc.reason)},
            )
        ]
    except Exception as exc:
        return [
            Finding(
                check_id="TCP-WEB-CONN-001",
                title="Local HTTP Probe Encountered an Error",
                category="Network & Web Posture",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_asset=url,
                summary=f"Probe to {url} failed: {type(exc).__name__}: {exc}",
                evidence={"target_url": url, "error": f"{type(exc).__name__}: {exc}"},
            )
        ]

    # 1. Missing & Weak HTTP Security Headers (TB2-006 .. TB2-013)
    for hdr_name, chk_id, tb_ref, sev, cwe, cvss, remed in SECURITY_HEADERS:
        val = hdrs.get(hdr_name.lower())
        if not val:
            findings.append(
                Finding(
                    check_id=chk_id,
                    title=f"Missing {hdr_name} Response Header ({tb_ref})",
                    category="Network & Web Posture",
                    status=FindingStatus.FAIL,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    affected_asset=f"{url}/",
                    summary=f"HTTP response from {url}/ omitted {hdr_name} ({cwe}, CVSS {cvss}).",
                    evidence={"url": f"{url}/", "missing_header": hdr_name, "cwe": cwe, "cvss": cvss, "ref": tb_ref},
                    remediation=remed,
                )
            )
        elif hdr_name == "Content-Security-Policy" and ("unsafe-inline" in val.lower() or "unsafe-eval" in val.lower()):
            findings.append(
                Finding(
                    check_id="TCP-WEB-CSP-002",
                    title="Weak Content-Security-Policy Allows unsafe-inline or unsafe-eval",
                    category="Network & Web Posture",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=f"{url}/",
                    summary=f"CSP header contains unsafe directives: {val} (CWE-693, CVSS 5.3).",
                    evidence={"url": f"{url}/", "csp_value": val, "cwe": "CWE-693", "cvss": 5.3},
                    remediation="Remove 'unsafe-inline' and 'unsafe-eval' from Content-Security-Policy and use nonces or hashes.",
                )
            )

    # Collect JS bundle & discover /api/* endpoints dynamically
    bundle = _collect_client_bundle(url, html_body, timeout=timeout)
    discovered_apis = sorted(set(API_ROUTE_RE.findall(bundle)))

    # 2. CORS Audit across / and discovered API endpoints (TB2-003 + active reflection check)
    cors_targets = ["/"] + [ep for ep in ("/api/items", "/api/wallet") if ep in discovered_apis or ep == "/api/items"]
    cors_reflected: List[Dict[str, Any]] = []
    cors_missing_eps: List[str] = []
    for ep in dict.fromkeys(cors_targets):
        try:
            st, ehdrs, _, _ = _http_request(f"{url}{ep}", method="GET", headers={"Origin": evil_origin}, timeout=timeout)
            if st == 404 and ep != "/":
                continue
            acao = ehdrs.get("access-control-allow-origin")
            acac = (ehdrs.get("access-control-allow-credentials") or "").lower()
            if not acao:
                cors_missing_eps.append(ep)
            elif acao == evil_origin or (acao == "*" and acac == "true"):
                cors_reflected.append({"endpoint": ep, "acao": acao, "acac": acac})
        except Exception:
            continue

    if cors_reflected:
        findings.append(
            Finding(
                check_id="TCP-WEB-CORS-002",
                title="Permissive CORS Policy Reflects Untrusted Origin",
                category="Network & Web Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=url,
                summary=f"API endpoint(s) reflected untrusted Origin '{evil_origin}' in Access-Control-Allow-Origin (CWE-942, CVSS 7.5).",
                evidence={"tested_origin": evil_origin, "vulnerable_endpoints": cors_reflected, "cwe": "CWE-942", "cvss": 7.5},
                remediation="Restrict Access-Control-Allow-Origin to an exact allowlist of trusted origins and never reflect arbitrary Origin headers.",
            )
        )
    elif cors_missing_eps:
        findings.append(
            Finding(
                check_id="TCP-WEB-CORS-001",
                title="Absence of Cross-Origin Resource Sharing (CORS) Configuration (TB2-003)",
                category="Network & Web Posture",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=f"{url}/",
                summary="Tested web/API responses did not include Access-Control-Allow-Origin for an untrusted Origin; define and document intended CORS policy.",
                evidence={"tested_endpoints": cors_missing_eps, "tested_origin": evil_origin, "acao": None, "cwe": "CWE-942", "ref": "TB2-003"},
                remediation="Formally document cross-origin access requirements and enforce an explicit origin allowlist if cross-origin access is needed.",
            )
        )

    # 3. Client Bundle Static Audit for Web Storage Tokens & Logout State Hygiene (TB2-014, TB2-015)
    stored_keys = _extract_storage_token_keys(bundle)
    if stored_keys:
        findings.append(
            Finding(
                check_id="TCP-WEB-STOR-001",
                title="Authentication Token Stored in Browser Local/Session Storage (TB2-014)",
                category="Web Client & Session Hygiene",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=url,
                summary=f"Client script persists authentication token key(s) {stored_keys} in browser Web Storage (CWE-922, CVSS 5.4).",
                evidence={"url": url, "local_storage_keys": stored_keys, "cwe": "CWE-922", "cvss": 5.4, "ref": "TB2-014"},
                remediation="Use Secure, HttpOnly, SameSite cookies instead of localStorage for session tokens and enforce strict CSP.",
            )
        )
        has_logout = "logout" in bundle.lower() or "log out" in bundle.lower()
        has_remove = (
            "localstorage.removeitem" in bundle.lower()
            or "localstorage.clear" in bundle.lower()
            or "sessionstorage.removeitem" in bundle.lower()
        )
        if has_logout and not has_remove:
            findings.append(
                Finding(
                    check_id="TCP-WEB-STATE-001",
                    title="Client-Side Session State Not Sanitized on Logout (TB2-015)",
                    category="Web Client & Session Hygiene",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    affected_asset=url,
                    summary="Logout flow does not clear persisted token/UI state synchronously, risking transient cross-account UI exposure (CWE-613, CVSS 5.9).",
                    evidence={"url": url, "local_storage_keys": stored_keys, "cwe": "CWE-613", "cvss": 5.9, "ref": "TB2-015"},
                    remediation="Clear persisted tokens and reset all in-memory/DOM user state synchronously on logout before rendering views.",
                )
            )

    # 4. Stateful Auth, Registration, Enumeration, 2-Account Token Entropy & Logout Replay
    valid_creds: Optional[Tuple[str, str]] = None
    if active_auth_probe:
        probe_a = f"tirtcp_a_{uuid.uuid4().hex[:6]}"
        probe_b = f"tirtcp_b_{uuid.uuid4().hex[:6]}"
        weak_pass = "1234"

        reg_a_st, _, reg_a_body, _ = _http_json(
            f"{url}/api/register",
            {"username": probe_a, "password": weak_pass},
            headers={"Origin": url},
            timeout=timeout,
        )
        reg_a_ok = reg_a_st in (200, 201) and (
            '"ok":true' in reg_a_body.replace(" ", "").lower()
            or "token" in reg_a_body.lower()
            or "success" in reg_a_body.lower()
        )
        if reg_a_ok:
            valid_creds = (probe_a, weak_pass)
            findings.append(
                Finding(
                    check_id="TCP-WEB-REG-001",
                    title="Weak Password Policy Allowing Easily Guessable Passwords (TB2-002)",
                    category="Authentication & Session Management",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=f"{url}/api/register",
                    summary="POST /api/register accepted a 4-character predictable password ('1234') without server-side strength enforcement (CWE-521, CVSS 6.5).",
                    evidence={"endpoint": f"{url}/api/register", "http_status": reg_a_st, "tested_password_len": 4, "cwe": "CWE-521", "cvss": 6.5, "ref": "TB2-002"},
                    remediation="Enforce server-side minimum password length (>= 12-15 chars), block common/compromised passwords, and hash with Argon2id or bcrypt.",
                )
            )

        # Register second disposable user for cross-account token analysis
        reg_b_st, _, reg_b_body, _ = _http_json(
            f"{url}/api/register",
            {"username": probe_b, "password": weak_pass},
            headers={"Origin": url},
            timeout=timeout,
        )
        reg_b_ok = reg_b_st in (200, 201) and (
            '"ok":true' in reg_b_body.replace(" ", "").lower()
            or "token" in reg_b_body.lower()
            or "success" in reg_b_body.lower()
        )

        # Test server-side bypass with ultra-short 2-char password
        probe_short = f"tirtcp_s_{uuid.uuid4().hex[:6]}"
        reg_s_st, _, reg_s_body, _ = _http_json(
            f"{url}/api/register",
            {"username": probe_short, "password": "ab"},
            headers={"Origin": url},
            timeout=timeout,
        )
        if reg_s_st in (200, 201) and '"ok":true' in reg_s_body.replace(" ", "").lower():
            findings.append(
                Finding(
                    check_id="TCP-WEB-REG-002",
                    title="Server-Side Password Length Validation Bypassed (2-Char Password Accepted)",
                    category="Authentication & Session Management",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=f"{url}/api/register",
                    summary="Direct POST /api/register accepted a 2-character password ('ab'), proving password length enforcement is client-side only (CWE-602, CVSS 7.3).",
                    evidence={"endpoint": f"{url}/api/register", "http_status": reg_s_st, "tested_password_len": 2, "cwe": "CWE-602", "cvss": 7.3},
                    remediation="Enforce all password length and complexity rules strictly on the server side across registration and password-change endpoints.",
                )
            )

        # Brute-force / rate-limit + progressive-delay check (TB2-001)
        bf_statuses: List[int] = []
        bf_latencies: List[float] = []
        bf_bodies: List[str] = []
        for idx in range(8):
            st, _, bdy, ms = _http_json(
                f"{url}/api/login",
                {"username": probe_a, "password": f"wrong_pass_{idx}"},
                headers={"Origin": url},
                timeout=timeout,
            )
            bf_statuses.append(st)
            bf_latencies.append(ms)
            bf_bodies.append(bdy)

        if bf_statuses and all(s == 401 for s in bf_statuses) and 429 not in bf_statuses:
            avg_first_half = sum(bf_latencies[:4]) / 4.0
            avg_second_half = sum(bf_latencies[4:]) / 4.0
            progressive_delay = avg_second_half > (avg_first_half * 2.5 + 150.0)
            if not progressive_delay:
                findings.append(
                    Finding(
                        check_id="TCP-WEB-AUTH-001",
                        title="Insufficient Login Attempt Restrictions Enabling Brute-Force Attacks (TB2-001)",
                        category="Authentication & Session Management",
                        status=FindingStatus.FAIL,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        affected_asset=f"{url}/api/login",
                        summary=(
                            f"8 consecutive failed logins returned HTTP 401 with no lockout, HTTP 429 rate limiting, "
                            f"or progressive delay (avg latency {avg_second_half:.1f} ms) (CWE-307, CVSS 7.5)."
                        ),
                        evidence={
                            "endpoint": f"{url}/api/login",
                            "attempt_statuses": bf_statuses,
                            "latencies_ms": bf_latencies,
                            "cwe": "CWE-307",
                            "cvss": 7.5,
                            "ref": "TB2-001",
                        },
                        remediation="Enforce per-account and per-IP rate limiting (HTTP 429), exponential backoff, and temporary account lockout after repeated failed logins.",
                    )
                )

        # Differential Username Enumeration check (CWE-204)
        if reg_a_ok and bf_bodies:
            missing_user = f"nonexistent_{uuid.uuid4().hex[:10]}"
            m_st, _, m_body, _ = _http_json(
                f"{url}/api/login",
                {"username": missing_user, "password": "wrong_password_1"},
                headers={"Origin": url},
                timeout=timeout,
            )
            if (m_st != bf_statuses[0]) or (m_body.strip() != bf_bodies[0].strip()):
                findings.append(
                    Finding(
                        check_id="TCP-WEB-ENUM-001",
                        title="Username Enumeration via Distinct Login Error Responses",
                        category="Authentication & Session Management",
                        status=FindingStatus.FAIL,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_asset=f"{url}/api/login",
                        summary="POST /api/login returns different responses for existing vs. non-existent usernames, allowing account enumeration (CWE-204, CVSS 5.3).",
                        evidence={
                            "endpoint": f"{url}/api/login",
                            "existing_user_status": bf_statuses[0],
                            "existing_user_body": bf_bodies[0][:160],
                            "missing_user_status": m_st,
                            "missing_user_body": m_body[:160],
                            "cwe": "CWE-204",
                            "cvss": 5.3,
                        },
                        remediation="Return an identical HTTP status code and generic error message (e.g., 'Invalid username or password') regardless of whether the account exists.",
                    )
                )

        # Two-Account Session Token Entropy & Structural Analysis (TB2-004)
        acct_tokens: Dict[str, List[str]] = {probe_a: [], probe_b: []}
        all_tokens: List[str] = []
        accounts_to_sample = [(probe_a, weak_pass)] + ([(probe_b, weak_pass)] if reg_b_ok else [])
        for uname, pwd in accounts_to_sample:
            for _ in range(3):
                lst, _, lbody, _ = _http_json(
                    f"{url}/api/login",
                    {"username": uname, "password": pwd},
                    headers={"Origin": url},
                    timeout=timeout,
                )
                if lst == 200:
                    try:
                        tok = json.loads(lbody).get("token")
                        if isinstance(tok, str) and tok:
                            acct_tokens[uname].append(tok)
                            all_tokens.append(tok)
                    except (OSError, ValueError, KeyError):
                        continue

        tok_analysis = analyze_token_samples(all_tokens, account_tokens={k: v for k, v in acct_tokens.items() if v})
        if tok_analysis.get("weak"):
            reasons_text = "; ".join(tok_analysis["reasons"])
            findings.append(
                Finding(
                    check_id="TCP-WEB-TOK-001",
                    title="Repeated and Structured Components Observed in Session Tokens (TB2-004)",
                    category="Authentication & Session Management",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH if tok_analysis.get("cross_account_prefix") else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=f"{url}/api/login",
                    summary=f"Session token analysis across {len(accounts_to_sample)} account(s) revealed structural weaknesses: {reasons_text} (CWE-330, CVSS 6.8).",
                    evidence={**tok_analysis, "cwe": "CWE-330", "cvss": 6.8, "ref": "TB2-004"},
                    remediation="Generate session tokens exclusively from a CSPRNG (e.g., BCryptGenRandom / secrets.token_hex(32)) with >= 128 bits of unpadded randomness.",
                )
            )

        # Server-Side Logout Token Revocation Check (TB2-15)
        if all_tokens:
            revocation_finding = probe_logout_token_invalidation(
                url,
                all_tokens[-1],
                protected_endpoints=discovered_apis,
                timeout=timeout,
            )
            if revocation_finding:
                findings.append(revocation_finding)

    # 5. Oversized (~2 MB) Whitespace-Padded Login Request Body Check (TB2-005)
    if check_oversized_login:
        test_u, test_p = valid_creds if valid_creds else ("probe", "invalid_pass")
        pad_spaces = " " * (2 * 1024 * 1024)
        payload = f'{{"username":"{test_u}",{pad_spaces}"password":"{test_p}"}}'.encode("utf-8")
        try:
            st, _, resp_body, _ = _http_request(
                f"{url}/api/login",
                method="POST",
                body=payload,
                headers={"Content-Type": "application/json", "Origin": url},
                timeout=max(timeout, 8.0),
            )
            parsed_json_error = st in (400, 401) and resp_body.lstrip().startswith("{")
            if st == 200 or parsed_json_error:
                findings.append(
                    Finding(
                        check_id="TCP-WEB-BODY-001",
                        title="Insufficient Request Body Size Restrictions on Login Endpoint (TB2-005)",
                        category="Network & Web Posture",
                        status=FindingStatus.FAIL,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_asset=f"{url}/api/login",
                        summary=(
                            f"POST /api/login accepted and parsed a {len(payload):,}-byte (~2 MB) JSON payload "
                            f"(HTTP {st}) instead of rejecting oversized bodies with HTTP 413 (CWE-400, CVSS 5.3)."
                        ),
                        evidence={
                            "url": f"{url}/api/login",
                            "payload_bytes": len(payload),
                            "http_status": st,
                            "used_valid_credentials": bool(valid_creds),
                            "cwe": "CWE-400",
                            "cvss": 5.3,
                            "ref": "TB2-005",
                        },
                        remediation="Enforce a strict maximum request body limit (e.g., <= 8 KB) at the HTTP parser/proxy layer before JSON deserialization and return HTTP 413 Payload Too Large.",
                    )
                )
            elif st != 413:
                findings.append(
                    Finding(
                        check_id="TCP-WEB-BODY-001",
                        title=f"Oversized Login Request Returned HTTP {st} Instead of 413 (TB2-005)",
                        category="Network & Web Posture",
                        status=FindingStatus.OBSERVATION,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        affected_asset=f"{url}/api/login",
                        summary=f"POST /api/login returned HTTP {st} for a ~2 MB body.",
                        evidence={"url": f"{url}/api/login", "payload_bytes": len(payload), "http_status": st, "cwe": "CWE-400"},
                        remediation="Reject oversized request bodies explicitly with HTTP 413 Payload Too Large.",
                    )
                )
        except (OSError, ValueError):
            return findings

    return findings


def _coerce_schema_enum(enum_cls: Any, raw_val: Any, default: Any) -> Any:
    if isinstance(raw_val, enum_cls):
        return raw_val
    key = str(raw_val or "").strip().lower()
    for member in enum_cls:
        if member.name.lower() == key or str(member.value).strip().lower() == key:
            return member
    return default


def load_browser_audit_findings(json_path: Path) -> List[Finding]:
    """
    Ingest findings exported by scripts/browser_session_audit.py (TB2-14 / TB2-15)
    into native TIRtcp Finding objects for JSON, SARIF, HTML, and PDF reports.
    """
    p = Path(json_path)
    if not p.exists():
        return [
            Finding(
                check_id="TCP-WEB-BROWSER-000",
                title="Browser Session Audit JSON Not Found",
                category="Web Client & Session Hygiene",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=str(p),
                summary=f"Supplied --browser-audit-json file does not exist: {p}.",
                evidence={"requested_path": str(p)},
            )
        ]

    try:
        payload = json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
    except Exception as exc:
        return [
            Finding(
                check_id="TCP-WEB-BROWSER-000",
                title="Browser Session Audit JSON Parse Error",
                category="Web Client & Session Hygiene",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_asset=str(p),
                summary=f"Could not parse browser audit JSON ({type(exc).__name__}: {exc}).",
                evidence={"requested_path": str(p), "error": str(exc)},
            )
        ]

    raw_items = payload.get("findings", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
    target_url = payload.get("target_url", str(p)) if isinstance(payload, dict) else str(p)
    findings: List[Finding] = []

    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            continue
        ev = dict(item.get("evidence") or {})
        for meta_key in ("ref", "cwe", "cvss"):
            if item.get(meta_key) is not None and meta_key not in ev:
                ev[meta_key] = item[meta_key]
        ev["source_report"] = str(p)

        shot_raw = ev.get("screenshot")
        if isinstance(shot_raw, str) and shot_raw.strip():
            shot_path = Path(shot_raw)
            if not shot_path.exists():
                candidate = p.parent / shot_path.name
                if candidate.exists():
                    shot_path = candidate
            if shot_path.exists() and shot_path.is_file():
                raw_img = shot_path.read_bytes()
                ev["screenshot"] = str(shot_path.resolve())
                ev["screenshot_exists"] = True
                ev["screenshot_size_bytes"] = len(raw_img)
                ev["screenshot_sha256"] = hashlib.sha256(raw_img).hexdigest()
            else:
                ev["screenshot_exists"] = False

        findings.append(
            Finding(
                check_id=str(item.get("check_id") or f"TCP-WEB-BROWSER-{idx + 1:03d}"),
                title=str(item.get("title") or "Live Browser Session Security Finding"),
                category=str(item.get("category") or "Web Client & Session Hygiene"),
                status=_coerce_schema_enum(FindingStatus, item.get("status"), FindingStatus.FAIL),
                severity=_coerce_schema_enum(Severity, item.get("severity"), Severity.MEDIUM),
                confidence=_coerce_schema_enum(Confidence, item.get("confidence"), Confidence.HIGH),
                affected_asset=str(item.get("affected_asset") or target_url),
                summary=str(item.get("summary") or "Finding imported from live Playwright browser session audit."),
                evidence=ev,
                remediation=str(item.get("remediation") or ""),
            )
        )

    return findings


def inject_evidence_screenshots_into_html(
    html_text: str,
    findings: List[Any],
    max_image_bytes: int = 5 * 1024 * 1024,
) -> str:
    """
    Append an idempotent, WeasyPrint-compatible Proof-of-Concept Screenshots section
    before </body> for any finding whose evidence references a local image file.
    """
    if not html_text or 'id="tirtcp-browser-poc-screenshots"' in html_text:
        return html_text

    mime_map = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
    }
    cards: List[str] = []

    for f in findings or []:
        ev = getattr(f, "evidence", None) if not isinstance(f, dict) else f.get("evidence")
        if not isinstance(ev, dict):
            continue
        shot_raw = ev.get("screenshot")
        if not isinstance(shot_raw, str) or not shot_raw.strip():
            continue
        shot_path = Path(shot_raw)
        if not shot_path.exists() or not shot_path.is_file():
            continue
        mime = mime_map.get(shot_path.suffix.lower())
        if not mime:
            continue
        raw_bytes = shot_path.read_bytes()
        if not raw_bytes or len(raw_bytes) > max_image_bytes:
            continue

        b64 = base64.b64encode(raw_bytes).decode("ascii")
        sha = ev.get("screenshot_sha256") or hashlib.sha256(raw_bytes).hexdigest()
        chk_id = html.escape(str(getattr(f, "check_id", None) if not isinstance(f, dict) else f.get("check_id", "")))
        title = html.escape(str(getattr(f, "title", None) if not isinstance(f, dict) else f.get("title", "")))
        ref = html.escape(str(ev.get("ref") or ""))
        ref_badge = f" [{ref}]" if ref else ""
        fname = html.escape(shot_path.name)

        cards.append(
            '<div style="border:1px solid #cbd5e1;border-radius:8px;padding:12px;margin:14px 0;'
            'background:#ffffff;break-inside:avoid;page-break-inside:avoid;">'
            f'<div style="font-weight:700;font-size:14px;color:#0f172a;margin-bottom:4px;">{chk_id}{ref_badge} — {title}</div>'
            f'<div style="font-size:11px;color:#475569;margin-bottom:8px;">Artifact: {fname} | SHA-256: {html.escape(str(sha)[:16])}...</div>'
            f'<img src="data:{mime};base64,{b64}" alt="{chk_id} PoC" '
            'style="max-width:100%;height:auto;border:1px solid #94a3b8;border-radius:4px;display:block;" />'
            "</div>"
        )

    if not cards:
        return html_text

    section = (
        '\n<section id="tirtcp-browser-poc-screenshots" '
        'style="margin:24px auto;padding:16px;border-top:2px solid #334155;">'
        '<h2 style="font-size:18px;color:#0f172a;margin:0 0 10px 0;">'
        "Live Browser Session Audit — Visual Proof-of-Concept Evidence</h2>"
        + "".join(cards)
        + "</section>\n"
    )
    if re.search(r"</body>", html_text, flags=re.IGNORECASE):
        return re.sub(r"</body>", lambda _: section + "</body>", html_text, count=1, flags=re.IGNORECASE)
    return html_text + section
