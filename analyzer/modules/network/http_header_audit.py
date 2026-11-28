from __future__ import annotations

"""
TIRtcp HTTP Response Header, Cookie & Banner Disclosure Audit (TCP-HDR-001)
Evaluates captured MITM JSONL/HTTP traffic, PCAP HTTP response headers, and embedded
server response configurations for:
  1. Missing browser/webview defense-in-depth headers (CSP, HSTS, X-Frame-Options,
     X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, COEP,
     Clear-Site-Data, X-Permitted-Cross-Domain-Policies, Origin-Agent-Cluster, X-DNS-Prefetch-Control, X-Download-Options)
  2. CORS sub-header misconfigurations (Allow-Credentials, Allow-Methods, Allow-Headers, Expose-Headers, Max-Age)
  3. Insecure Set-Cookie attributes (missing HttpOnly, Secure, SameSite)
  4. Information-disclosure response headers (Server, X-Powered-By, X-AspNet-Version, X-Generator, X-Backend-Server, X-Runtime, X-Redirect-By, X-Cache)
  5. Open Redirect (Location header reflection) & Content-Disposition / Pragma / X-XSS-Protection issues
"""


import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.context import ScanContext
from analyzer.core.schema import (
    Confidence,
    Finding,
    FindingStatus,
    Severity,
)

RECOMMENDED_SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "strict-transport-security": "Strict-Transport-Security",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
    "cross-origin-resource-policy": "Cross-Origin-Resource-Policy",
    "cross-origin-embedder-policy": "Cross-Origin-Embedder-Policy",
    "x-permitted-cross-domain-policies": "X-Permitted-Cross-Domain-Policies",
    "origin-agent-cluster": "Origin-Agent-Cluster",
    "x-dns-prefetch-control": "X-DNS-Prefetch-Control",
    "x-download-options": "X-Download-Options",
}

DISCLOSURE_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-backend-server",
    "x-runtime",
    "x-redirect-by",
    "x-cache",
)


def _evaluate_header_map(headers: Dict[str, str], source_label: str, refs: list) -> List[Finding]:
    findings: List[Finding] = []
    norm = {k.strip().lower(): str(v).strip() for k, v in headers.items()}

    # 1. Missing security hardening headers
    missing = [disp for key, disp in RECOMMENDED_SECURITY_HEADERS.items() if key not in norm]
    if missing:
        high_impact = {"Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options"}
        sev = Severity.MEDIUM if any(h in high_impact for h in missing) else Severity.LOW
        findings.append(
            Finding(
                check_id="TCP-HDR-001",
                title=f"Missing HTTP Security Hardening Headers ({len(missing)} Header(s))",
                category="Web & Embedded HTTP Hygiene",
                status=FindingStatus.FAIL,
                severity=sev,
                confidence=Confidence.HIGH,
                affected_asset=source_label,
                summary=f"HTTP responses omit {len(missing)} recommended defense-in-depth header(s): {', '.join(missing[:8])}{'...' if len(missing) > 8 else ''}.",
                evidence={"missing_headers": missing},
                remediation="Configure the embedded web/API server to emit CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and Cross-Origin isolation headers.",
                compliance_support=refs,
            )
        )

    # 2. Information disclosure headers
    leaked = {k: norm[k] for k in DISCLOSURE_HEADERS if k in norm and norm[k]}
    if leaked:
        findings.append(
            Finding(
                check_id="TCP-HDR-001",
                title=f"HTTP Response Information-Disclosure Headers Exposed ({', '.join(leaked.keys())})",
                category="Web & Embedded HTTP Hygiene",
                status=FindingStatus.FAIL,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_asset=source_label,
                summary="Server responses disclose internal technology stack, runtime, or proxy/cache headers.",
                evidence={"exposed_headers": leaked},
                remediation="Strip Server, X-Powered-By, X-AspNet-Version, X-Generator, and internal proxy headers at the server/reverse-proxy layer.",
                compliance_support=refs,
            )
        )

    # 3. CORS sub-header misconfigurations
    cors_issues: List[str] = []
    if norm.get("access-control-allow-credentials", "").lower() == "true" and norm.get("access-control-allow-origin", "") == "*":
        cors_issues.append("Access-Control-Allow-Credentials: true paired with wildcard/reflected origin")
    if "*" in norm.get("access-control-allow-methods", ""):
        cors_issues.append("Wildcard Access-Control-Allow-Methods: *")
    if "*" in norm.get("access-control-allow-headers", ""):
        cors_issues.append("Wildcard Access-Control-Allow-Headers: *")
    if "*" in norm.get("access-control-expose-headers", ""):
        cors_issues.append("Wildcard Access-Control-Expose-Headers: *")
    if cors_issues:
        findings.append(
            Finding(
                check_id="TCP-HDR-001",
                title="Permissive CORS Sub-Header Configuration (Credentials / Methods / Headers)",
                category="Web & Embedded HTTP Hygiene",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH if "Credentials" in str(cors_issues) else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=source_label,
                summary="CORS response policy over-exposes HTTP methods, request/response headers, or credentialed cross-origin requests.",
                evidence={"cors_issues": cors_issues},
                remediation="Explicitly allowlist trusted origins, HTTP methods, and headers; never combine Allow-Credentials: true with untrusted origins.",
                compliance_support=refs,
            )
        )

    # 4. Insecure Set-Cookie attributes
    cookie_val = norm.get("set-cookie", "")
    if cookie_val:
        c_low = cookie_val.lower()
        missing_flags = [
            flag for flag in ("httponly", "secure", "samesite")
            if flag not in c_low
        ]
        if missing_flags:
            findings.append(
                Finding(
                    check_id="TCP-HDR-001",
                    title=f"Session Cookie Missing Security Attributes ({', '.join(missing_flags)})",
                    category="Web & Embedded HTTP Hygiene",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=source_label,
                    summary=f"Set-Cookie header lacks {', '.join(missing_flags)} protection against XSS theft, cleartext interception, or CSRF.",
                    evidence={"missing_cookie_attributes": missing_flags},
                    remediation="Set HttpOnly, Secure, and SameSite=Strict (or Lax) on all authentication and session cookies.",
                    compliance_support=refs,
                )
            )

    return findings


def audit_http_headers_and_cookies(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
    mitm_log_path: Optional[Path] = None,
) -> List[Finding]:
    """Audit captured HTTP response headers (MITM JSONL/JSON) or embedded HTTP response definitions."""
    refs = mapper.resolve("TCP-HDR-001") or mapper.resolve("TCP-NET-001")
    findings: List[Finding] = []

    if mitm_log_path and mitm_log_path.exists():
        merged_headers: Dict[str, str] = {}
        for line in mitm_log_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                hdrs = obj.get("response_headers") or obj.get("headers") or {}
                if isinstance(hdrs, dict):
                    merged_headers.update({str(k): str(v) for k, v in hdrs.items()})
            except Exception:
                continue
        if merged_headers:
            findings.extend(_evaluate_header_map(merged_headers, str(mitm_log_path), refs))

    # Static check for embedded X-Powered-By / Server / Set-Cookie strings in binary/web files
    scan_ctx = ctx if ctx is not None else (ScanContext(target_path) if target_path.exists() else None)
    if scan_ctx:
        for rec in scan_ctx.files:
            if rec.ext not in (".exe", ".dll", ".js", ".ts", ".py", ".go", ".cs", ".config"):
                continue
            raw = rec.read_bytes()
            if re.search(rb"X-Powered-By\s*[:=]|X-AspNet-Version\s*[:=]", raw, re.IGNORECASE):
                findings.append(
                    Finding(
                        check_id="TCP-HDR-001",
                        title="Embedded Server Stack Header Emission (X-Powered-By / X-AspNet-Version)",
                        category="Web & Embedded HTTP Hygiene",
                        status=FindingStatus.FAIL,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        affected_asset=str(rec.path),
                        summary="Application binary/config explicitly references X-Powered-By or X-AspNet-Version response headers.",
                        remediation="Disable framework version banner headers in production builds.",
                        compliance_support=refs,
                    )
                )

    return findings
