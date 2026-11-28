from __future__ import annotations

"""
TIRtcp Thick-Client Licensing, Residual Temp/Autosave & Debug Probe Audit (TCP-LIC-001)
Detects:
  1. Client-side license/paywall validation flags & local registry license keys (tamperable offline)
  2. Unencrypted autosave / temporary workspace file handling (.autosave, %TEMP% plaintext residue)
  3. Shipped internal self-test, diagnostic probe, or attack-probe routines in release builds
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
    Severity,
)

LICENSE_TAMPER_RE = re.compile(
    rb"(?:isLicensed|licenseValid|isPremium|enterpriseEnabled|bypassLicense|trialExpired|Software\\\\[A-Za-z0-9_.-]+\\\\License)",
    re.IGNORECASE,
)
AUTOSAVE_RESIDUE_RE = re.compile(
    rb"(?:\.autosave|\.bak|autosave[_-]?(?:dir|path|file)|GetTempPath[AW]?|AppData\\\\Local\\\\Temp)",
    re.IGNORECASE,
)
DEBUG_PROBE_RE = re.compile(
    rb"(?:--self-test|attack[-_]?probe|debug[-_]?endpoint|/debug/pprof|/internal/probe|test[-_]?harness)",
    re.IGNORECASE,
)


def audit_licensing_and_residue(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
) -> List[Finding]:
    """Audit thick-client binaries/scripts for client-side license gates, temp/autosave residue, and shipped debug probes."""
    refs = mapper.resolve("TCP-LIC-001") or mapper.resolve("TCP-BIN-001")
    findings: List[Finding] = []

    if not target_path.exists():
        return findings

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)

    for rec in scan_ctx.files:
        if rec.ext not in (".exe", ".dll", ".js", ".ts", ".py", ".cs", ".asar", ".json"):
            continue
        raw_disk = rec.read_bytes()
        if not raw_disk:
            continue
        raw = extract_normalized_text_corpus(raw_disk)

        lic_hits = sorted({m.group(0).decode("ascii", errors="ignore") for m in LICENSE_TAMPER_RE.finditer(raw)})
        if lic_hits:
            findings.append(
                Finding(
                    check_id="TCP-LIC-001",
                    title="Client-Side License / Feature Gate & Local Registry Verification Detected",
                    category="Client Integrity & Business Logic",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    affected_asset=str(rec.path),
                    summary=(
                        "Binary/script references client-side license state flags or local registry license keys, "
                        "enabling offline binary patching, response manipulation, or registry tampering to unlock paid/enterprise features."
                    ),
                    evidence={"license_indicators": lic_hits[:12]},
                    remediation="Enforce server-side entitlement checks and sign offline license blobs with asymmetric cryptography (Ed25519/RSA-PSS) bound to hardware/tenant claims.",
                    compliance_support=refs,
                )
            )

        autosave_hits = sorted({m.group(0).decode("ascii", errors="ignore") for m in AUTOSAVE_RESIDUE_RE.finditer(raw)})
        if autosave_hits and any(k in "".join(autosave_hits).lower() for k in ("autosave", ".bak")):
            findings.append(
                Finding(
                    check_id="TCP-LIC-001",
                    title="Autosave / Temporary Workspace File Handling Requires Residual Data Protection",
                    category="Data at Rest & Temp Hygiene",
                    status=FindingStatus.OBSERVATION,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    affected_asset=str(rec.path),
                    summary=(
                        "Application implements .autosave or temporary workspace persistence. Verify files are encrypted at rest "
                        "(DPAPI/AES-GCM), created with restrictive user ACLs, and securely wiped on exit/logout."
                    ),
                    evidence={"autosave_indicators": autosave_hits[:10]},
                    remediation="Encrypt autosave/temp files via Windows DPAPI, restrict directory ACLs to the active user SID, and purge temporary files upon normal and crash recovery exits.",
                    compliance_support=refs,
                )
            )

        probe_hits = sorted({m.group(0).decode("ascii", errors="ignore") for m in DEBUG_PROBE_RE.finditer(raw)})
        if probe_hits:
            findings.append(
                Finding(
                    check_id="TCP-LIC-001",
                    title=f"Internal Self-Test / Diagnostic Probe Routines Shipped in Release Build ({', '.join(probe_hits[:4])})",
                    category="Attack Surface & Build Hygiene",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=str(rec.path),
                    summary=(
                        f"Release artifact contains embedded diagnostic/self-test or attack-probe switches ({', '.join(probe_hits[:6])}), "
                        "increasing exposed attack surface and aiding attacker reconnaissance."
                    ),
                    evidence={"debug_probe_markers": probe_hits[:12]},
                    remediation="Strip self-test, diagnostic probe, and debug endpoints from production release builds via compile-time feature flags.",
                    compliance_support=refs,
                )
            )

    return findings
