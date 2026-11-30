from __future__ import annotations

import json
import math
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

SECURITY_HEADERS: List[Tuple[str, str, str, Severity, str, float, str]] = [
    ("Content-Security-Policy", "TCP-WEB-CSP-001", "TB2-006", Severity.MEDIUM, "CWE-693", 5.3, "Configure a restrictive Content-Security-Policy header."),
    ("X-Frame-Options", "TCP-WEB-XFO-001", "TB2-007", Severity.LOW, "CWE-1021", 4.3, "Set X-Frame-Options to DENY or SAMEORIGIN and define CSP frame-ancestors."),
    ("X-Content-Type-Options", "TCP-WEB-XCTO-001", "TB2-008", Severity.LOW, "CWE-693", 3.7, "Set X-Content-Type-Options: nosniff."),
    ("Referrer-Policy", "TCP-WEB-REF-001", "TB2-009", Severity.INFO, "CWE-200", 3.1, "Configure Referrer-Policy (e.g., strict-origin-when-cross-origin)."),
    ("Permissions-Policy", "TCP-WEB-PERM-001", "TB2-010", Severity.INFO, "CWE-693", 3.1, "Restrict unused browser features via Permissions-Policy."),
    ("Cross-Origin-Opener-Policy", "TCP-WEB-COOP-001", "TB2-011", Severity.INFO, "CWE-346", 3.1, "Set Cross-Origin-Opener-Policy: same-origin where appropriate."),
    ("Cross-Origin-Resource-Policy", "TCP-WEB-CORP-001", "TB2-012", Severity.INFO, "CWE-346", 3.1, "Set Cross-Origin-Resource-Policy: same-origin or same-site."),
    ("Cross-Origin-Embedder-Policy", "TCP-WEB-COEP-001", "TB2-013", Severity.INFO, "CWE-346", 3.1, "Set Cross-Origin-Embedder-Policy if cross-origin isolation is required."),
]

SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\x22\x27]([^\x22\x27]+)[\x22\x27]", re.IGNORECASE)
LOCALSTORAGE_TOKEN_RE = re.compile(
    r"localStorage\.setItem\s*\(\s*[\x22\x27]([^\x22\x27]*(?:token|auth|session|jwt)[^\x22\x27]*)[\x22\x27]",
    re.IGNORECASE,
)


def discover_process_tcp_ports(process_name: str) -> List[int]:
    clean = "".join(ch for ch in (process_name or "") if ch.isalnum() or ch in ("_", "-"))
    if not clean:
        return []
    ps = (
        f"$pids = @(Get-Process -Name '{clean}' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id); "
        "if ($pids.Count -gt 0) { "
        "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
        "Where-Object { $pids -contains $_.OwningProcess } | "
        "Select-Object -ExpandProperty LocalPort -Unique }"
    )
    try:
        out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True, timeout=6)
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


def _http_json(
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 4.0,
) -> Tuple[int, Dict[str, str], str]:
    body = json.dumps(payload).encode("utf-8")
    req_hdrs = {"Content-Type": "application/json"}
    if headers:
        req_hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, raw
    except urllib.error.HTTPError as he:
        raw = ""
        try:
            raw = he.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        return he.code, {k.lower(): v for k, v in he.headers.items()}, raw


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return round(-sum((value.count(ch) / n) * math.log2(value.count(ch) / n) for ch in set(value)), 3)


def analyze_token_samples(tokens: List[str]) -> Dict[str, Any]:
    clean = [t.strip() for t in tokens if isinstance(t, str) and t.strip()]
    if len(clean) < 2:
        return {"sample_count": len(clean), "weak": False, "reasons": []}

    reasons: List[str] = []
    lengths = sorted({len(t) for t in clean})
    trailing_zeros = [t for t in clean if t.endswith("0000")]
    if trailing_zeros:
        reasons.append(f"{len(trailing_zeros)}/{len(clean)} token(s) end with trailing zero bytes ('0000')")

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
        "avg_shannon_entropy": avg_entropy,
        "shared_fragments": sorted(shared_chunks)[:10],
        "trailing_zero_count": len(trailing_zeros),
        "weak": bool(reasons),
        "reasons": reasons,
    }


def _collect_client_bundle(base_url: str, html_body: str, timeout: float = 4.0) -> str:
    chunks = [html_body]
    seen: set[str] = set()
    for src in SCRIPT_SRC_RE.findall(html_body)[:12]:
        full = urllib.parse.urljoin(base_url + "/", src)
        if not full.startswith(base_url) or full in seen:
            continue
        seen.add(full)
        try:
            with urllib.request.urlopen(full, timeout=timeout) as r:
                chunks.append(r.read().decode("utf-8", errors="replace"))
        except Exception:
            continue
    return chr(10).join(chunks)


def audit_local_http_posture(
    base_url: str,
    active_auth_probe: bool = False,
    check_oversized_login: bool = False,
    timeout: float = 4.0,
) -> List[Finding]:
    url = base_url.rstrip("/")
    findings: List[Finding] = []

    try:
        req = urllib.request.Request(f"{url}/", headers={"Origin": "https://example-attacker.com"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            html_body = resp.read().decode("utf-8", errors="replace")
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
                summary=f"Could not connect to {url}: {exc.reason}.",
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

    for hdr_name, chk_id, tb_ref, sev, cwe, cvss, remed in SECURITY_HEADERS:
        if hdr_name.lower() not in hdrs:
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

    acao = hdrs.get("access-control-allow-origin")
    if not acao:
        findings.append(
            Finding(
                check_id="TCP-WEB-CORS-001",
                title="Absence of Cross-Origin Resource Sharing (CORS) Configuration (TB2-003)",
                category="Network & Web Posture",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=f"{url}/",
                summary="Response did not include Access-Control-Allow-Origin for an external Origin.",
                evidence={"url": f"{url}/", "tested_origin": "https://example-attacker.com", "acao": None, "cwe": "CWE-942"},
                remediation="Define and document allowed origins; configure an explicit allowlist if cross-origin calls are needed.",
            )
        )

    bundle = _collect_client_bundle(url, html_body, timeout=timeout)
    stored_keys = sorted(set(LOCALSTORAGE_TOKEN_RE.findall(bundle)))
    if stored_keys:
        findings.append(
            Finding(
                check_id="TCP-WEB-STOR-001",
                title="Authentication Token Stored in Browser Local Storage (TB2-014)",
                category="Web Client & Session Hygiene",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=url,
                summary=f"Client script stores token key(s) {stored_keys} in localStorage (CWE-922, CVSS 5.4).",
                evidence={"url": url, "local_storage_keys": stored_keys, "cwe": "CWE-922", "cvss": 5.4, "ref": "TB2-014"},
                remediation="Use Secure, HttpOnly, SameSite cookies rather than localStorage for session tokens.",
            )
        )
        has_logout = "logout" in bundle.lower() or "log out" in bundle.lower()
        has_remove = "localstorage.removeitem" in bundle.lower() or "localstorage.clear" in bundle.lower()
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
                    summary="Logout flow does not clear persisted token/UI state synchronously (CWE-613, CVSS 5.9).",
                    evidence={"url": url, "local_storage_keys": stored_keys, "cwe": "CWE-613", "cvss": 5.9, "ref": "TB2-015"},
                    remediation="Clear localStorage tokens and reset user state synchronously on logout.",
                )
            )

    if active_auth_probe:
        probe_user = f"tirtcp_probe_{uuid.uuid4().hex[:8]}"
        weak_pass = "1234"
        reg_status, _, reg_body = _http_json(
            f"{url}/api/register",
            {"username": probe_user, "password": weak_pass},
            headers={"Origin": url},
            timeout=timeout,
        )
        reg_ok = reg_status in (200, 201) and (
            '"ok":true' in reg_body.replace(" ", "").lower()
            or "token" in reg_body.lower()
            or "success" in reg_body.lower()
        )
        if reg_ok:
            findings.append(
                Finding(
                    check_id="TCP-WEB-REG-001",
                    title="Weak Password Policy Allowing Easily Guessable Passwords (TB2-002)",
                    category="Authentication & Session Management",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=f"{url}/api/register",
                    summary="POST /api/register accepted a 4-character password ('1234') (CWE-521, CVSS 6.5).",
                    evidence={"endpoint": f"{url}/api/register", "http_status": reg_status, "cwe": "CWE-521", "cvss": 6.5, "ref": "TB2-002"},
                    remediation="Enforce server-side minimum password length and reject weak/common passwords.",
                )
            )

        bf_statuses: List[int] = []
        for idx in range(8):
            st, _, _ = _http_json(
                f"{url}/api/login",
                {"username": probe_user, "password": f"wrong_pass_{idx}"},
                headers={"Origin": url},
                timeout=timeout,
            )
            bf_statuses.append(st)
        if bf_statuses and all(s == 401 for s in bf_statuses) and 429 not in bf_statuses:
            findings.append(
                Finding(
                    check_id="TCP-WEB-AUTH-001",
                    title="Insufficient Login Attempt Restrictions Enabling Brute-Force Attacks (TB2-001)",
                    category="Authentication & Session Management",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=f"{url}/api/login",
                    summary="8 failed login attempts returned HTTP 401 without rate limiting or lockout (CWE-307, CVSS 7.5).",
                    evidence={"endpoint": f"{url}/api/login", "attempt_statuses": bf_statuses, "cwe": "CWE-307", "cvss": 7.5, "ref": "TB2-001"},
                    remediation="Add rate limiting (HTTP 429), progressive backoff, or lockout on repeated failed logins.",
                )
            )

        issued_tokens: List[str] = []
        for _ in range(4):
            lst, _, lbody = _http_json(
                f"{url}/api/login",
                {"username": probe_user, "password": weak_pass},
                headers={"Origin": url},
                timeout=timeout,
            )
            if lst == 200:
                try:
                    tok = json.loads(lbody).get("token")
                    if isinstance(tok, str) and tok:
                        issued_tokens.append(tok)
                except Exception:
                    pass
        tok_analysis = analyze_token_samples(issued_tokens)
        if tok_analysis.get("weak"):
            reasons_text = "; ".join(tok_analysis["reasons"])
            findings.append(
                Finding(
                    check_id="TCP-WEB-TOK-001",
                    title="Repeated and Structured Components Observed in Session Tokens (TB2-004)",
                    category="Authentication & Session Management",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=f"{url}/api/login",
                    summary=f"Token patterns detected: {reasons_text} (CWE-330, CVSS 6.8).",
                    evidence={**tok_analysis, "cwe": "CWE-330", "cvss": 6.8, "ref": "TB2-004"},
                    remediation="Generate session tokens from a CSPRNG with sufficient entropy and no fixed/zero blocks.",
                )
            )

    if check_oversized_login:
        payload = ('{"username":"probe","pad":"' + ("x" * (2 * 1024 * 1024)) + '","password":"x"}').encode("utf-8")
        preq = urllib.request.Request(
            f"{url}/api/login",
            data=payload,
            headers={"Content-Type": "application/json", "Origin": url},
            method="POST",
        )
        try:
            with urllib.request.urlopen(preq, timeout=timeout) as presp:
                if presp.status == 200:
                    findings.append(
                        Finding(
                            check_id="TCP-WEB-BODY-001",
                            title="Insufficient Request Body Size Restrictions on Login Endpoint (TB2-005)",
                            category="Network & Web Posture",
                            status=FindingStatus.FAIL,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            affected_asset=f"{url}/api/login",
                            summary="POST /api/login accepted an ~2 MB JSON body with HTTP 200 instead of HTTP 413 (CWE-400, CVSS 5.3).",
                            evidence={"url": f"{url}/api/login", "payload_bytes": len(payload), "http_status": presp.status, "cwe": "CWE-400", "cvss": 5.3, "ref": "TB2-005"},
                            remediation="Reject oversized request bodies on /api/login with HTTP 413 Payload Too Large.",
                        )
                    )
        except urllib.error.HTTPError as he:
            if he.code != 413:
                findings.append(
                    Finding(
                        check_id="TCP-WEB-BODY-001",
                        title=f"Oversized Login Request Returned HTTP {he.code} (TB2-005)",
                        category="Network & Web Posture",
                        status=FindingStatus.OBSERVATION,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        affected_asset=f"{url}/api/login",
                        summary=f"POST /api/login returned HTTP {he.code} for a ~2 MB body.",
                        evidence={"url": f"{url}/api/login", "payload_bytes": len(payload), "http_status": he.code, "cwe": "CWE-400"},
                        remediation="Enforce maximum body size and return HTTP 413 for oversized payloads.",
                    )
                )
        except Exception:
            pass

    return findings
