from __future__ import annotations

"""
TIRtcp Embedded Local API & Financial/Admin Route Surface Audit (TCP-API-001)
Extracts high-risk REST/RPC routes (/refund, /wallet, /topup, /upload, /admin, /register)
and flags weak password policies, unrestricted upload indicators, or missing request size limits.
"""


import re
from pathlib import Path
from typing import List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.context import ScanContext
from analyzer.modules.static_audit.qt_and_wide_extractor import extract_normalized_text_corpus
from analyzer.core.schema import (
    Confidence,
    Finding,
    FindingStatus,
    PlaybookRef,
    Severity,
)

SENSITIVE_API_ROUTE_RE = re.compile(
    rb"(?:/api(?:/v\d+)?)?/(?:admin|refund|wallet|topup|top-up|payout|reward|credit|upload|file|export|listing|assets?)\b",
    re.IGNORECASE,
)
WEAK_PWD_LEN_RE = re.compile(
    rb"(?:min(?:imum)?[_-]?password[_-]?len(?:gth)?|passwordMinLength)\s*[:=]\s*[1-6]\b",
    re.IGNORECASE,
)


def audit_embedded_api_surface(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
) -> List[Finding]:
    """Identify sensitive local/backend API routes, upload endpoints, and weak auth policy constants."""
    refs = mapper.resolve("TCP-API-001") or mapper.resolve("TCP-PAIR-001")
    findings: List[Finding] = []

    if not target_path.exists():
        return findings

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)

    for rec in scan_ctx.files:
        if rec.ext not in (".exe", ".dll", ".js", ".ts", ".py", ".go", ".cs", ".json"):
            continue
        raw_disk = rec.read_bytes()
        if not raw_disk:
            continue
        raw = extract_normalized_text_corpus(raw_disk)

        routes = sorted({m.group(0).decode("ascii", errors="ignore") for m in SENSITIVE_API_ROUTE_RE.finditer(raw)})
        if routes:
            has_body_limit = bool(re.search(rb"MaxBytesReader|maxBodySize|bodyParser\.json\(\{\s*limit|CONTENT_LENGTH_MAX", raw, re.IGNORECASE))
            findings.append(
                Finding(
                    check_id="TCP-API-001",
                    title=f"High-Risk Financial / Admin / Upload API Routes Exposed ({', '.join(routes[:5])})",
                    category="Embedded API & Business Logic",
                    status=FindingStatus.MANUAL_REQUIRED,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=str(rec.path),
                    summary=(
                        f"Discovered {len(routes)} sensitive API endpoint(s) ({', '.join(routes[:8])}). "
                        "Verify server-side RBAC/auth before body parsing, race-condition locking on wallet/top-up mutations, "
                        "CSRF protection, IDOR ownership checks, and strict upload allowlists."
                    ),
                    evidence={
                        "discovered_routes": routes[:20],
                        "explicit_request_body_limit_detected": has_body_limit,
                    },
                    remediation=(
                        "Enforce authentication/authorization middleware before body parsing, wrap wallet top-up/refund mutations in atomic DB transactions "
                        "with idempotency keys, validate decimal precision, and enforce strict request body size limits."
                    ),
                    manual_playbook=PlaybookRef(
                        tool="Embedded API AuthZ, Race Condition & Input Validation Verification",
                        objective="Verify financial, administrative, and file-upload routes enforce RBAC before body parsing, idempotency under concurrency, and strict upload/size validation.",
                    ),
                    compliance_support=refs,
                )
            )

        if WEAK_PWD_LEN_RE.search(raw):
            findings.append(
                Finding(
                    check_id="TCP-API-001",
                    title="Weak Minimum Password Length Policy (< 8 Characters) Configured",
                    category="Authentication & Session Management",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=str(rec.path),
                    summary="Application configuration specifies a minimum password length below 8 characters.",
                    remediation="Enforce a minimum password length of 12+ characters (or >=8 with MFA) per NIST SP 800-63B and PCI DSS v4.0.",
                    compliance_support=refs,
                )
            )

    return findings
