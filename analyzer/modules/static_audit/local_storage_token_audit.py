"""
TIRtcp Local Secrets, Electron/CEF Storage & Credential Manager Audit (TCP-STOR-001)
Addresses VoidStealer / Storm stealer / Electron session-theft resistance:
  1. Audits Electron & CEF profile artifacts (Local State, LevelDB, IndexedDB, Cookies)
  2. Checks Windows Credential Manager entries when --live-host is enabled
  3. Emits token-lifetime & device-binding replay verification guidance
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.context import ScanContext
from analyzer.core.schema import (
    Confidence,
    Finding,
    FindingStatus,
    PlaybookRef,
    Severity,
)

ELECTRON_CEF_MARKERS = {"local state", "cookies", "login data", "web data", "network persistent state"}


def audit_electron_cef_and_credman(
    target_path: Path,
    mapper: ComplianceMapper,
    ctx: Optional[ScanContext] = None,
    live_host: bool = False,
) -> List[Finding]:
    """Detect unencrypted/portable session stores in Electron/CEF directories and Windows Credential Manager."""
    refs = mapper.resolve("TCP-STOR-001") or mapper.resolve("TCP-SEC-001")
    findings: List[Finding] = []
    if not target_path.exists():
        return findings

    scan_ctx = ctx if ctx is not None else ScanContext(target_path)
    storage_hits: List[str] = []

    for rec in scan_ctx.files:
        low_name = rec.path.name.lower()
        low_parts = [p.lower() for p in rec.path.parts]
        if low_name in ELECTRON_CEF_MARKERS or "leveldb" in low_parts or "indexeddb" in low_parts:
            storage_hits.append(str(rec.path))

    credman_targets: List[str] = []
    if live_host and os.name == "nt":
        stem = target_path.stem.lower()
        try:
            out = subprocess.check_output(["cmdkey", "/list"], text=True, errors="replace", timeout=8)
            for line in out.splitlines():
                if "Target:" in line and (len(stem) < 4 or stem in line.lower()):
                    credman_targets.append(line.strip())
        except OSError:
            credman_targets = []

    if storage_hits or credman_targets:
        findings.append(
            Finding(
                check_id="TCP-STOR-001",
                title=f"Local Session Storage & Credential Artifacts Exposed ({len(storage_hits)} store(s), {len(credman_targets)} CredMan entry(s))",
                category="Local Storage & Session-Theft Resistance",
                status=FindingStatus.FAIL if storage_hits else FindingStatus.OBSERVATION,
                severity=Severity.HIGH if storage_hits else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="Application persists session/token stores (Electron/CEF LevelDB/Local State/Cookies) or Windows Credential Manager entries that must be tested for cross-machine replay.",
                evidence={
                    "electron_cef_storage_paths": storage_hits[:20],
                    "credential_manager_targets": credman_targets[:15],
                },
                remediation="Bind refresh/session tokens to hardware/TPM device keys (DPoP / mTLS / Windows App-Bound Encryption), enforce short TTLs, and purge storage on logout.",
                manual_playbook=PlaybookRef(
                    tool="Token Replay Harness / DPAPI Inspector",
                    objective="Assume local profile/LevelDB files are exfiltrated by an infostealer and test whether tokens replay from a second machine.",
                    steps=[
                        "Copy the extracted LevelDB / Cookies / Local State tokens to a separate host/IP.",
                        "Replay the session/refresh token against the backend API.",
                        "Verify the backend rejects un-bound replay, enforces rotation detection, and invalidates tokens immediately on logout.",
                    ],
                ),
                compliance_support=refs,
            )
        )

    return findings
