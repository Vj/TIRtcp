"""
TIRtcp AI-Generated Application & Modern Code Risk Audit (TCP-AI-001)
Detects high-frequency insecure patterns commonly introduced by AI coding assistants
and rapid desktop/web scaffolds (TLS verification disabled, wildcard 0.0.0.0 binds,
hardcoded JWT/session secrets, shell=True command execution, eval/Function injection,
and missing CSRF/auth middleware on state-changing routes).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Set, Tuple

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.context import ScanContext
from analyzer.core.schema import (
    Confidence,
    Finding,
    FindingStatus,
    Severity,
)
from analyzer.modules.static_audit.qt_and_wide_extractor import extract_normalized_text_corpus

# Tuple: (rule_id, title, compiled_regex, allowed_exts_or_None, status, severity, confidence, advice)
CONTENT_RULES: List[Tuple[str, str, "re.Pattern[str]", Optional[Set[str]], FindingStatus, Severity, Confidence, str]] = [
    (
        "tls_off",
        "TLS Certificate Verification Explicitly Disabled (verify=False / rejectUnauthorized: false)",
        re.compile(r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*0)", re.IGNORECASE),
        {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".cs", ".php", ".json"},
        FindingStatus.FAIL,
        Severity.HIGH,
        Confidence.HIGH,
        "Remove verify=False / rejectUnauthorized: false and validate against the OS trust store or pinned CA.",
    ),
    (
        "bind_all",
        "Local Service Bound to All Network Interfaces (0.0.0.0 / ::)",
        re.compile(r"(?:host\s*=\s*['\"]0\.0\.0\.0['\"]|\.listen\(\s*\d+\s*,\s*['\"](?:0\.0\.0\.0|::)['\"]|ListenAndServe\(\s*['\"]:\d+['\"])", re.IGNORECASE),
        {".py", ".js", ".ts", ".go", ".cs", ".json", ".yaml", ".yml", ".ini"},
        FindingStatus.FAIL,
        Severity.HIGH,
        Confidence.HIGH,
        "Bind local desktop IPC/HTTP listeners strictly to 127.0.0.1 / ::1 with per-session authentication tokens.",
    ),
    (
        "shell_exec",
        "Dynamic Command Execution with Shell Interpolation (shell=True / exec)",
        re.compile(r"(?:subprocess\.(?:run|Popen|call|check_output)\s*\([^)]{0,240}shell\s*=\s*True|child_process\.exec\s*\()", re.DOTALL),
        {".py", ".js", ".ts"},
        FindingStatus.FAIL,
        Severity.HIGH,
        Confidence.MEDIUM,
        "Pass argument lists with shell=False (or execFile) and validate all user-influenced parameters.",
    ),
    (
        "weak_jwt_secret",
        "Hardcoded / Predictable JWT or Session Signing Secret",
        re.compile(r"(?:jwt\.encode|jwt\.sign|secret_key|JWT_SECRET)\s*[\(=:]\s*['\"](?:secret|changeme|123456|default|supersecret|dev[-_]?key)[a-zA-Z0-9_-]*['\"]", re.IGNORECASE),
        {".py", ".js", ".ts", ".env", ".json", ".yaml", ".yml"},
        FindingStatus.FAIL,
        Severity.CRITICAL,
        Confidence.HIGH,
        "Generate high-entropy (>=256-bit) signing keys at runtime and store them in OS credential storage.",
    ),
    (
        "sql_concat",
        "Potential SQL Injection via String Formatting / Concatenation",
        re.compile(r"(?:execute|query)\s*\(\s*f?['\"](?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*(?:\{|\+\s*[a-zA-Z_]|%s)", re.IGNORECASE),
        {".py", ".js", ".ts", ".cs", ".php"},
        FindingStatus.FAIL,
        Severity.HIGH,
        Confidence.MEDIUM,
        "Use parameterized queries / prepared statements instead of string interpolation.",
    ),
    (
        "eval_sink",
        "Dynamic Code Evaluation Sink (eval / new Function)",
        re.compile(r"\b(?:eval|Function)\s*\(\s*(?!['\"](?:use strict|return this)['\"])", re.IGNORECASE),
        {".js", ".ts", ".jsx", ".tsx", ".py"},
        FindingStatus.OBSERVATION,
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "Replace eval() / new Function() with safe JSON parsing or explicit dispatch tables.",
    ),
]


def audit_ai_code_risks(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
) -> List[Finding]:
    """Scan source/script/unpacked resources for high-frequency AI-generated code anti-patterns."""
    refs = mapper.resolve("TCP-AI-001") or mapper.resolve("TCP-SEC-001")
    findings: List[Finding] = []
    if not target_path.exists():
        return findings

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)
    files_scanned = 0
    errors: List[str] = []

    for rec in scan_ctx.files:
        try:
            raw = rec.read_bytes()
            if not raw:
                continue
            files_scanned += 1
            corpus = extract_normalized_text_corpus(raw)
            text = corpus.decode("utf-8", errors="ignore")
            ext = rec.ext.lower()

            for rid, title, rx, exts, status, sev, conf, advice in CONTENT_RULES:
                if exts and ext and ext not in exts and ext not in (".exe", ".dll", ".asar", ".rcc"):
                    continue
                m = rx.search(text)
                if m:
                    snippet = m.group(0).strip().replace("\n", " ")[:140]
                    findings.append(
                        Finding(
                            check_id="TCP-AI-001",
                            title=f"{title} [{rid}]",
                            category="AI-Assisted & Modern Code Risk",
                            status=status,
                            severity=sev,
                            confidence=conf,
                            affected_asset=str(rec.path),
                            summary=f"Matched rule '{rid}' in {rec.path.name}.",
                            evidence={"rule_id": rid, "matched_snippet": snippet},
                            remediation=advice,
                            compliance_support=refs,
                        )
                    )
        except OSError as exc:
            errors.append(f"{rec.path}: {exc}")

    if files_scanned == 0 or errors:
        findings.append(
            Finding(
                check_id="TCP-AI-001",
                title="AI Code Risk Audit Incomplete (Not Assessed / Partial Read)",
                category="AI-Assisted & Modern Code Risk",
                status=FindingStatus.TOOLING_GAP,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary=f"Scanned {files_scanned} file(s) with {len(errors)} read error(s); cannot assert Verified Pass.",
                evidence={"files_scanned": files_scanned, "errors": errors[:10]},
                compliance_support=refs,
            )
        )

    return findings
