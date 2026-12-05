from __future__ import annotations

def _safe_extract_port(parsed_obj):
    try:
        return parsed_obj.port
    except ValueError:
        return None

"""
TIRtcp Authorization-Gated Local HTTP & Embedded API Prober
When --authorized is provided (and --no-active-probe is not set), probes local
HTTP/REST services bound by the target application to detect:
  1. All missing HTTP security headers, cookie flags, CORS sub-headers, and banner leaks (via _evaluate_header_map)
  2. Unauthenticated access to discovered administrative/financial/asset endpoints (/admin, /refund, /wallet, /assets)
  3. Missing rate-limiting (HTTP 429) on authentication endpoints (/login)
  4. Missing request body size limits on login/API endpoints
"""


import http.client
import socket
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.schema import (
    Confidence,
    Finding,
    FindingStatus,
    Severity,
)
from analyzer.modules.network.http_header_audit import _evaluate_header_map


def _send_local_http(
    host: str,
    port: int,
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 2.5,
) -> Optional[tuple[int, Dict[str, str], bytes]]:
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        resp_headers = {k: v for k, v in resp.getheaders()}
        resp_body = resp.read(65536)
        conn.close()
        return resp.status, resp_headers, resp_body
    except Exception:
        return None



def discover_live_localhost_urls() -> List[str]:
    """Enumerate active IPv4/IPv6 LISTENING sockets on localhost via netstat -ano."""
    import subprocess
    urls: List[str] = []
    win_sys_ports = {135, 445, 5040, 7680}
    try:
        out = subprocess.check_output(["netstat", "-ano", "-p", "TCP"], text=True, errors="replace", timeout=5)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "TCP" and parts[3].upper() == "LISTENING":
                local_addr = parts[1]
                host_part, port_str = local_addr.rsplit(":", 1)
                port = int(port_str)
                if port in win_sys_ports or (49664 <= port <= 49680):
                    continue
                if host_part in ("127.0.0.1", "0.0.0.0", "[::1]", "[::]"):
                    urls.append(f"http://127.0.0.1:{port}")
    except (OSError, ValueError):
        return sorted(set(urls))
    return sorted(set(urls))



def wait_for_localhost_listeners(timeout_seconds: int = 20) -> List[str]:
    """Poll netstat -ano until at least one application localhost port is LISTENING or timeout expires."""
    import time
    deadline = time.time() + max(1, timeout_seconds)
    while time.time() < deadline:
        urls = discover_live_localhost_urls()
        if urls:
            return urls
        time.sleep(1.0)
    return discover_live_localhost_urls()


def probe_local_http_surface(
    base_urls: List[str],
    discovered_routes: List[str],
    mapper: ComplianceMapper,
    authorized: bool = False,
) -> List[Finding]:
    """Actively probe local HTTP/API endpoints when --authorized is explicitly set."""
    if not authorized:
        return []
    base_urls = list(base_urls or []) + discover_live_localhost_urls()
    if not base_urls:
        return []

    hdr_refs = mapper.resolve("TCP-HDR-001") or mapper.resolve("TCP-NET-001")
    api_refs = mapper.resolve("TCP-API-001") or hdr_refs
    findings: List[Finding] = []
    seen_targets: set[str] = set()

    for raw_url in base_urls:
        u = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
        host = u.hostname or "127.0.0.1"
        # Authorized scope allows both localhost and explicit --local-url backend endpoints
        try:
            port = _safe_extract_port(u) or 8080
        except ValueError:
            continue

        key = f"{host}:{port}"
        if key in seen_targets:
            continue
        seen_targets.add(key)

        # Check if port is reachable
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            if s.connect_ex((host, port)) != 0:
                continue

        scheme = u.scheme or "http"
        target_label = f"{scheme}://{host}:{port}"

        # 1. Baseline GET + CORS preflight OPTIONS to capture full HTTP response headers
        res_get = _send_local_http(host, port, "GET", "/", headers={"Origin": "https://evil.example"})
        res_opt = _send_local_http(
            host,
            port,
            "OPTIONS",
            "/",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization, Content-Type",
            },
        )

        merged_headers: Dict[str, str] = {}
        if res_get:
            merged_headers.update(res_get[1])
        if res_opt:
            merged_headers.update(res_opt[1])

        if merged_headers:
            findings.extend(_evaluate_header_map(merged_headers, target_label, hdr_refs))

        # 2. Unauthenticated access check on discovered sensitive routes
        sensitive_paths = [
            r for r in discovered_routes
            if any(k in r.lower() for k in ("admin", "refund", "wallet", "asset", "export", "transaction"))
        ]
        unauth_accessible: List[str] = []
        for route in sorted(set(sensitive_paths))[:12]:
            r_res = _send_local_http(host, port, "GET", route)
            if r_res and r_res[0] in (200, 201, 204):
                unauth_accessible.append(f"{route} (HTTP {r_res[0]})")

        if unauth_accessible:
            findings.append(
                Finding(
                    check_id="TCP-API-001",
                    title=f"Broken Access Control: Unauthenticated Sensitive API Endpoint(s) Accessible ({len(unauth_accessible)})",
                    category="Embedded API & Business Logic",
                    status=FindingStatus.FAIL,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    affected_asset=target_label,
                    summary="Sensitive administrative, financial, or asset API endpoints returned HTTP 2xx without authentication credentials.",
                    evidence={"unauthenticated_endpoints": unauth_accessible},
                    remediation="Enforce server-side session/token authentication and role authorization on all administrative, wallet, and asset routes.",
                    compliance_support=api_refs,
                )
            )

        # 3. Login rate-limiting & oversized request body check
        login_routes = [r for r in discovered_routes if "login" in r.lower() or "auth" in r.lower()] or ["/api/login", "/login"]
        for lroute in login_routes[:2]:
            statuses: List[int] = []
            for _ in range(12):
                l_res = _send_local_http(
                    host,
                    port,
                    "POST",
                    lroute,
                    headers={"Content-Type": "application/json"},
                    body=b'{"username":"admin","password":"invalid_probe_password"}',
                )
                if l_res:
                    statuses.append(l_res[0])
            if len(statuses) >= 10 and 429 not in statuses and 423 not in statuses and all(s != 404 for s in statuses):
                findings.append(
                    Finding(
                        check_id="TCP-API-001",
                        title=f"No Brute-Force Rate Limiting or Account Lockout Detected on {lroute}",
                        category="Authentication & Session Management",
                        status=FindingStatus.FAIL,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_asset=f"{target_label}{lroute}",
                        summary=f"Sent 12 consecutive failed login attempts to {lroute} without receiving HTTP 429 or lockout.",
                        evidence={"endpoint": lroute, "observed_statuses": statuses},
                        remediation="Implement sliding-window IP/account rate limiting (HTTP 429) and progressive lockout after 5 failed attempts.",
                        compliance_support=api_refs,
                    )
                )

            # Oversized body check (1.5 MB payload)
            big_res = _send_local_http(
                host,
                port,
                "POST",
                lroute,
                headers={"Content-Type": "application/json"},
                body=b'{"username":"' + (b"A" * (1500 * 1024)) + b'","password":"x"}',
            )
            if big_res and big_res[0] not in (404, 413, 400):
                findings.append(
                    Finding(
                        check_id="TCP-API-001",
                        title=f"No Request Body Size Limit Enforced on {lroute} (Accepted 1.5 MB Payload with HTTP {big_res[0]})",
                        category="Web & Embedded HTTP Hygiene",
                        status=FindingStatus.FAIL,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        affected_asset=f"{target_label}{lroute}",
                        summary="Authentication endpoint accepted a 1.5 MB request payload without rejecting with HTTP 413 Payload Too Large.",
                        evidence={"endpoint": lroute, "status_for_1_5mb": big_res[0]},
                        remediation="Enforce strict max request body size limits (e.g., 16 KB for auth endpoints) at the HTTP server layer.",
                        compliance_support=api_refs,
                    )
                )

    return findings
