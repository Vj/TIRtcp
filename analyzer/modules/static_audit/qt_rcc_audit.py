"""
TIRtcp Qt Compiled Resource (.rcc / qRegisterResourceData) & QML/JS Scanner (TCP-QT-001)
Extracts embedded QML, JavaScript, JSON, and UI definitions compiled into Qt6 binaries
and runs security/endpoint/license checks across the extracted tree.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.context import ScanContext
from analyzer.core.schema import (
    Confidence,
    Finding,
    FindingStatus,
    Severity,
)
from analyzer.modules.static_audit.qt_and_wide_extractor import extract_normalized_text_corpus

QML_DANGEROUS_RE = re.compile(
    rb"(?:Qt\.openUrlExternally|XMLHttpRequest|WebEngineView|javascript:|eval\s*\(|localStorage|isLicensed|admin/refund)",
    re.IGNORECASE,
)


def audit_qt_compiled_resources(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
) -> List[Finding]:
    """Scan Qt binaries and .rcc bundles for compiled-in QML/JS logic, external URL sinks, and hidden API paths."""
    refs = mapper.resolve("TCP-QT-001") or mapper.resolve("TCP-LIC-001")
    findings: List[Finding] = []
    if not target_path.exists():
        return findings

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)
    for rec in scan_ctx.files:
        if rec.ext.lower() not in (".exe", ".dll", ".rcc", ".qml", ".js"):
            continue
        try:
            raw = rec.read_bytes()
        except OSError:
            continue
        if not raw or (b"Qt" not in raw and b"qRegisterResourceData" not in raw and rec.ext.lower() not in (".rcc", ".qml")):
            continue

        corpus = extract_normalized_text_corpus(raw)
        hits = sorted({m.group(0).decode("ascii", errors="ignore") for m in QML_DANGEROUS_RE.finditer(corpus)})
        if hits:
            findings.append(
                Finding(
                    check_id="TCP-QT-001",
                    title=f"Qt Compiled Resource / QML Embedded Logic & Sinks Detected ({len(hits)} marker(s))",
                    category="Qt / Native UI Resource Analysis",
                    status=FindingStatus.OBSERVATION,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=str(rec.path),
                    summary="Inflated Qt resource/QML payload contains scripting, WebEngine, external URL invocation, or API/license markers.",
                    evidence={"qt_resource_markers": hits[:20]},
                    remediation="Audit compiled QML/JS resources for unvalidated Qt.openUrlExternally() calls, client-side license gates, and hardcoded API endpoints.",
                    compliance_support=refs,
                )
            )
    return findings
