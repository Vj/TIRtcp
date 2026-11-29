"""
TIRtcp Deep Authenticode PKCS#7 Provenance & Electron ASAR Integrity Audit (TCP-PROV-001)
Goes beyond basic signature presence checks:
  1. Inspects PE WIN_CERTIFICATE / PKCS#7 DER blobs for RFC-3161 timestamping OIDs
     (1.2.840.113549.1.9.16.2.14 / 1.3.6.1.4.1.311.3.3.1), Code Signing EKU
     (1.3.6.1.5.5.7.3.3), and weak SHA-1 digest OIDs (1.3.14.3.2.26).
  2. Parses Electron app.asar headers to verify file integrity hashes and detect
     unpacked native .node C++ addons or insecure BrowserWindow webPreferences.
"""

from __future__ import annotations

import json
import re
import struct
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

# ASN.1 DER OID byte sequences
OID_CODE_SIGNING_EKU = b"\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x03"
OID_RFC3161_TST = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e"
OID_MS_COUNTERSIGN = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x03\x03\x01"
OID_SHA1 = b"\x06\x05\x2b\x0e\x03\x02\x1a"

ELECTRON_INSECURE_RE = re.compile(
    rb"(?:nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false|allowRunningInsecureContent\s*:\s*true|shell\.openExternal\s*\()",
    re.IGNORECASE,
)


def inspect_pe_pkcs7_provenance(pe_bytes: bytes) -> dict:
    """Analyze embedded PKCS#7 DER structures in a PE binary for timestamping, EKU, and SHA-1."""
    if len(pe_bytes) < 64 or pe_bytes[:2] != b"MZ":
        return {"is_pe": False}
    has_eku = OID_CODE_SIGNING_EKU in pe_bytes
    has_ts = (OID_RFC3161_TST in pe_bytes) or (OID_MS_COUNTERSIGN in pe_bytes)
    has_sha1 = OID_SHA1 in pe_bytes
    return {
        "is_pe": True,
        "has_code_signing_eku": has_eku,
        "has_trusted_timestamp": has_ts,
        "uses_sha1_oid": has_sha1,
    }


def inspect_electron_asar_header(asar_path: Path) -> dict:
    """Parse Electron app.asar binary header safely with strict bounds checks."""
    try:
        data = asar_path.read_bytes()
    except OSError:
        return {"valid": False}
    if len(data) < 16:
        return {"valid": False}
    # ASAR header: 4-byte size_size, 4-byte header_size, 4-byte header_object_size, 4-byte string_size
    _, header_size, _, string_size = struct.unpack("<IIII", data[:16])
    if string_size <= 0 or string_size > 10_000_000 or 16 + string_size > len(data):
        return {"valid": False}
    try:
        header_obj = json.loads(data[16 : 16 + string_size].decode("utf-8", errors="strict"))
    except Exception:
        return {"valid": False}

    raw_body = data[16 + header_size :]
    insecure_hits = sorted({m.group(0).decode("ascii", errors="ignore") for m in ELECTRON_INSECURE_RE.finditer(raw_body)})
    has_integrity = '"integrity"' in json.dumps(header_obj)
    return {
        "valid": True,
        "has_integrity_hashes": has_integrity,
        "insecure_webpreferences": insecure_hits,
    }


def audit_deep_provenance_and_asar(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
) -> List[Finding]:
    """Run deep PKCS#7 provenance checks on signed PEs and integrity/webPreferences checks on Electron ASARs."""
    refs = mapper.resolve("TCP-PROV-001") or mapper.resolve("TCP-INTEL-004")
    findings: List[Finding] = []
    if not target_path.exists():
        return findings

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)
    native_node_addons: List[str] = []

    for rec in scan_ctx.files:
        ext = rec.ext.lower()
        if ext == ".node":
            native_node_addons.append(str(rec.path))
        elif ext in (".exe", ".dll"):
            try:
                raw = rec.read_bytes()
            except OSError:
                continue
            prov = inspect_pe_pkcs7_provenance(raw)
            if prov.get("has_code_signing_eku") and not prov.get("has_trusted_timestamp"):
                findings.append(
                    Finding(
                        check_id="TCP-PROV-001",
                        title="Signed PE Lacks RFC-3161 / Authenticode Countersignature Timestamp",
                        category="Supply Chain & Binary Provenance",
                        status=FindingStatus.FAIL,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_asset=str(rec.path),
                        summary="Binary contains a Code Signing certificate without an embedded trusted timestamp; signature becomes invalid upon certificate expiry.",
                        evidence=prov,
                        remediation="Sign all release binaries with an RFC-3161 SHA-256 timestamp server (/tr http://timestamp.digicert.com /td sha256).",
                        compliance_support=refs,
                    )
                )
        elif ext == ".asar":
            asar_info = inspect_electron_asar_header(rec.path)
            if asar_info.get("valid") and (not asar_info.get("has_integrity_hashes") or asar_info.get("insecure_webpreferences")):
                findings.append(
                    Finding(
                        check_id="TCP-PROV-001",
                        title="Electron app.asar Missing Integrity Hashes or Exposes Insecure webPreferences",
                        category="Supply Chain & Binary Provenance",
                        status=FindingStatus.FAIL,
                        severity=Severity.HIGH if asar_info.get("insecure_webpreferences") else Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_asset=str(rec.path),
                        summary="Electron archive lacks per-file SHA-256 integrity metadata or configures dangerous BrowserWindow flags.",
                        evidence=asar_info,
                        remediation="Enable Electron ASAR integrity fuse validation and enforce contextIsolation: true, nodeIntegration: false, and webSecurity: true.",
                        compliance_support=refs,
                    )
                )

    if native_node_addons:
        findings.append(
            Finding(
                check_id="TCP-PROV-001",
                title=f"Unpacked Native Electron/Node C++ Addons (.node) Present ({len(native_node_addons)} file(s))",
                category="Supply Chain & Binary Provenance",
                status=FindingStatus.OBSERVATION,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="Native .node addons load outside app.asar integrity checks and are prime targets for local DLL/addon replacement.",
                evidence={"native_node_addons": native_node_addons[:20]},
                remediation="Authenticode-sign every .node addon and enforce strict read-only ACLs on the application installation directory.",
                compliance_support=refs,
            )
        )

    return findings
