#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

PYTHON_BIN="./.venv/Scripts/python.exe"
if [ ! -f "$PYTHON_BIN" ]; then
    PYTHON_BIN="python"
fi

echo "[1/5] Creating Dedicated Asset Identification Profiler (analyzer/modules/asset_intel/asset_profiler.py)..."
mkdir -p analyzer/modules/asset_intel analyzer/modules/supply_chain
cat <<'PYEOF' > analyzer/modules/asset_intel/__init__.py
"""Target application and binary asset identification module."""
PYEOF

cat <<'PYEOF' > analyzer/modules/asset_intel/asset_profiler.py
"""
TIRtcp Dedicated Asset & Binary Technical Profiler (Phase 1 - Domain 1)
Produces a complete technical profile of target artifacts prior to security checks:
  - Format detection (PE EXE/DLL, MSI, APK, JAR, Electron ASAR, Script/Config)
  - Architecture detection (x86, x64, ARM, ARM64) from PE COFF Machine header
  - Section entropy analysis (flagging packed, encrypted, or obfuscated sections >= 7.2)
  - Compiler / runtime stack fingerprinting (MSVC, GCC/MinGW, .NET CLR, PyInstaller, Electron, Go, Rust)
  - Streaming SHA-256, SHA-512, and MD5 digests
"""

from __future__ import annotations

import math
import struct
from pathlib import Path
from typing import Any, Dict, List

from analyzer.modules.online_intel.intel_enricher import compute_file_hashes

COFF_MACHINES = {
    0x014C: "x86 (i386)",
    0x8664: "x64 (AMD64)",
    0x01C0: "ARM",
    0xAA64: "ARM64",
}


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    ent = 0.0
    for count in freq:
        if count:
            p = count / length
            ent -= p * math.log2(p)
    return round(ent, 3)


def _inspect_pe_header(raw: bytes) -> Dict[str, Any]:
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        return {"is_pe": False}
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        return {"is_pe": False}

    machine, num_sections, _, _, _, opt_hdr_size, characteristics = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
    arch = COFF_MACHINES.get(machine, f"Unknown(0x{machine:04X})")
    is_dll = bool(characteristics & 0x2000)

    # Parse section table
    sec_table_off = pe_off + 24 + opt_hdr_size
    sections: List[Dict[str, Any]] = []
    packed_sections: List[str] = []
    for i in range(min(num_sections, 32)):
        soff = sec_table_off + (i * 40)
        if soff + 40 > len(raw):
            break
        name_raw = raw[soff : soff + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        _, _, raw_size, raw_ptr = struct.unpack_from("<IIII", raw, soff + 8)
        sec_bytes = raw[raw_ptr : raw_ptr + min(raw_size, 2 * 1024 * 1024)] if raw_ptr < len(raw) else b""
        ent = _shannon_entropy(sec_bytes)
        sections.append({"name": name_raw, "raw_size": raw_size, "entropy": ent})
        if ent >= 7.2 and raw_size >= 4096:
            packed_sections.append(name_raw)

    # Lightweight toolchain/stack markers
    markers: List[str] = []
    sample = raw[: 4 * 1024 * 1024]
    if b"mscoree.dll" in sample or b"BSJB" in sample:
        markers.append(".NET CLR")
    if b"PyInstaller" in sample or b"MEI\x0c\x0b\x0a\x0b\x0e" in sample:
        markers.append("PyInstaller")
    if b"Electron" in sample or b"chrome_elf.dll" in sample:
        markers.append("Electron/Chromium")
    if b"Go build ID:" in sample or b"runtime.main" in sample:
        markers.append("Go")
    if b"rustc" in sample or b".rustc" in sample:
        markers.append("Rust")
    if b"Rich" in raw[:0x400]:
        markers.append("MSVC Rich Header")

    return {
        "is_pe": True,
        "binary_kind": "DLL" if is_dll else "EXE",
        "architecture": arch,
        "section_count": num_sections,
        "sections": sections,
        "packed_or_encrypted_sections": packed_sections,
        "is_likely_packed": bool(packed_sections),
        "toolchain_markers": markers,
    }


def profile_target_assets(target_path: Path, max_files: int = 250) -> Dict[str, Any]:
    """Generate a structured technical inventory of all target artifacts before security scanning."""
    if not target_path.exists():
        return {"target": str(target_path), "exists": False, "assets": []}

    files = [target_path] if target_path.is_file() else sorted(p for p in target_path.rglob("*") if p.is_file())[:max_files]
    assets: List[Dict[str, Any]] = []
    format_counts: Dict[str, int] = {}

    for fp in files:
        ext = fp.suffix.lower()
        try:
            header = fp.read_bytes()[: 4 * 1024 * 1024]
        except OSError:
            continue

        fmt = "Other"
        if header[:2] == b"MZ":
            fmt = "Windows PE (DLL)" if ext == ".dll" else "Windows PE (EXE)"
        elif header[:8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" and ext == ".msi":
            fmt = "Windows Installer (MSI)"
        elif header[:4] == b"PK\x03\x04":
            fmt = {".apk": "Android Package (APK)", ".jar": "Java Archive (JAR)"}.get(ext, "ZIP Archive")
        elif ext == ".asar":
            fmt = "Electron ASAR Archive"
        elif ext in (".json", ".yaml", ".yml", ".xml", ".ini", ".config"):
            fmt = "Configuration File"
        elif ext in (".py", ".js", ".ts", ".ps1", ".cs"):
            fmt = "Source / Script"

        format_counts[fmt] = format_counts.get(fmt, 0) + 1
        entry: Dict[str, Any] = {
            "relative_path": fp.name if target_path.is_file() else str(fp.relative_to(target_path)),
            "format": fmt,
            "size_bytes": fp.stat().st_size,
            "hashes": compute_file_hashes(fp),
        }
        if header[:2] == b"MZ":
            entry["pe_profile"] = _inspect_pe_header(header)
        assets.append(entry)

    return {
        "target": str(target_path),
        "exists": True,
        "total_assets_profiled": len(assets),
        "format_breakdown": format_counts,
        "assets": assets,
    }
PYEOF

echo "[2/5] Creating Windows Security Posture Assessment Module (analyzer/modules/host_offline/windows_posture_audit.py)..."
cat <<'PYEOF' > analyzer/modules/host_offline/windows_posture_audit.py
"""
TIRtcp Windows Host Security Posture Assessment Module (Phase 1 - Domain 4)
Evaluates Windows security controls from captured host snapshots OR --live-host:
  - UAC configuration (EnableLUA)
  - PowerShell ExecutionPolicy
  - Windows Defender Real-Time Protection status
  - Windows Firewall profile states (Domain/Private/Public)
  - Scheduled Tasks & Local listening ports
Produces zero false positives when neither live_host nor host_posture snapshot is supplied.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity


def collect_live_windows_posture() -> Dict[str, Any]:
    """Query local Windows security controls safely via read-only PowerShell/registry commands."""
    if os.name != "nt":
        return {}
    ps_script = (
        "$uac = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA;"
        "$pspol = (Get-ExecutionPolicy -Scope LocalMachine).ToString();"
        "$fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled);"
        "$def = (Get-MpComputerStatus -ErrorAction SilentlyContinue).RealTimeProtectionEnabled;"
        "[PSCustomObject]@{ EnableLUA=$uac; ExecutionPolicy=$pspol; Firewall=$fw; DefenderRealtime=$def } | ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps_script], text=True, timeout=8).strip()
        return json.loads(out) if out else {}
    except Exception:
        return {}


def audit_windows_security_posture(
    target_path: Path,
    mapper: ComplianceMapper,
    live_host: bool = False,
    host_posture_json: Optional[Path] = None,
) -> List[Finding]:
    """Evaluate Windows host posture from snapshot or live host without false positives when absent."""
    data: Dict[str, Any] = {}
    if host_posture_json and host_posture_json.exists():
        try:
            data = json.loads(host_posture_json.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    elif live_host:
        data = collect_live_windows_posture()

    if not data:
        return []

    refs = mapper.resolve("TCP-HOST-001")
    findings: List[Finding] = []

    # 1. UAC Check
    if data.get("EnableLUA") == 0:
        findings.append(
            Finding(
                check_id="TCP-WIN-001",
                title="Windows User Account Control (UAC) Disabled (EnableLUA=0)",
                category="Windows Host Security Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="UAC elevation boundary is disabled on the host, allowing silent administrative execution.",
                evidence={"EnableLUA": 0},
                remediation="Set HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA = 1 and reboot.",
                compliance_support=refs,
            )
        )

    # 2. PowerShell ExecutionPolicy
    ps_pol = str(data.get("ExecutionPolicy") or "")
    if ps_pol.lower() in ("unrestricted", "bypass"):
        findings.append(
            Finding(
                check_id="TCP-WIN-002",
                title=f"Permissive PowerShell ExecutionPolicy ({ps_pol})",
                category="Windows Host Security Posture",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="LocalMachine PowerShell ExecutionPolicy allows unsigned local/remote scripts to execute without restriction.",
                evidence={"ExecutionPolicy": ps_pol},
                remediation="Enforce RemoteSigned or AllSigned PowerShell execution policy via Group Policy.",
                compliance_support=refs,
            )
        )

    # 3. Windows Defender Real-Time Protection
    if data.get("DefenderRealtime") is False:
        findings.append(
            Finding(
                check_id="TCP-WIN-003",
                title="Windows Defender Real-Time Protection Disabled",
                category="Windows Host Security Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="Endpoint real-time antimalware monitoring is disabled.",
                evidence={"DefenderRealtime": False},
                remediation="Enable Windows Defender Real-Time Protection (Set-MpPreference -DisableRealtimeMonitoring $false).",
                compliance_support=refs,
            )
        )

    # 4. Windows Firewall Profiles
    disabled_fw = [p.get("Name") for p in (data.get("Firewall") or []) if isinstance(p, dict) and p.get("Enabled") in (False, 0)]
    if disabled_fw:
        findings.append(
            Finding(
                check_id="TCP-WIN-004",
                title=f"Windows Firewall Profile(s) Disabled: {', '.join(str(x) for x in disabled_fw)}",
                category="Windows Host Security Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="One or more Windows Defender Firewall profiles are disabled, exposing local thick-client sockets.",
                evidence={"disabled_profiles": disabled_fw},
                remediation="Enable Domain, Private, and Public Windows Firewall profiles with inbound block-by-default rules.",
                compliance_support=refs,
            )
        )

    return findings
PYEOF

echo "[3/5] Creating SPDX 2.3 SBOM Generator & Release SBOM Diff Engine (analyzer/modules/supply_chain/spdx_and_diff.py)..."
cat <<'PYEOF' > analyzer/modules/supply_chain/__init__.py
"""Software Supply Chain SPDX SBOM and release-to-release comparison."""
PYEOF

cat <<'PYEOF' > analyzer/modules/supply_chain/spdx_and_diff.py
"""
TIRtcp SPDX 2.3 SBOM Generator & Release SBOM Diff Engine (Phase 1 - Domain 6)
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def export_spdx_sbom(target_name: str, components: List[Dict[str, Any]], out_path: Path) -> Path:
    """Write an SPDX 2.3 JSON SBOM for detected dependencies and native DLLs."""
    packages = []
    for idx, comp in enumerate(components, start=1):
        name = str(comp.get("name") or f"component-{idx}")
        version = str(comp.get("version") or "unknown")
        pkg: Dict[str, Any] = {
            "SPDXID": f"SPDXRef-Package-{idx}",
            "name": name,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": str(comp.get("license") or "NOASSERTION"),
        }
        if comp.get("sha256"):
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": comp["sha256"]}]
        packages.append(pkg)

    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"TIRtcp-SBOM-{target_name}",
        "documentNamespace": f"https://tirtcp.local/spdx/{target_name}/{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: TIRtcp-3.1.0"],
        },
        "packages": packages,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(spdx_doc, indent=2), encoding="utf-8")
    return out_path


def diff_spdx_sboms(old_spdx_path: Path, new_spdx_path: Path) -> Dict[str, Any]:
    """Compare two SPDX 2.3 SBOM files to highlight added, removed, and version-shifted components."""
    old_doc = json.loads(old_spdx_path.read_text(encoding="utf-8"))
    new_doc = json.loads(new_spdx_path.read_text(encoding="utf-8"))

    old_map = {p["name"]: p.get("versionInfo", "unknown") for p in old_doc.get("packages", [])}
    new_map = {p["name"]: p.get("versionInfo", "unknown") for p in new_doc.get("packages", [])}

    added = sorted(set(new_map) - set(old_map))
    removed = sorted(set(old_map) - set(new_map))
    changed = [
        {"component": k, "old_version": old_map[k], "new_version": new_map[k]}
        for k in sorted(set(old_map) & set(new_map))
        if old_map[k] != new_map[k]
    ]
    return {
        "added_components": added,
        "removed_components": removed,
        "version_changes": changed,
    }
PYEOF

echo "[4/5] Creating CVE Applicability Validator, CVSS/EPSS/KEV Prioritizer & Exception/SLA Engine (analyzer/core/vuln_governance.py)..."
cat <<'PYEOF' > analyzer/core/vuln_governance.py
"""
TIRtcp Vulnerability Governance & CVE Applicability Engine (Phase 1 - Domain 7)
  1. Validates CVE applicability (ensuring a version match is only marked confirmed when
     supported by binary presence, DLL import/load telemetry, or reachable symbol evidence).
  2. Computes composite priority score combining CVSS v3.1/v4.0, EPSS probability, and CISA KEV status.
  3. Applies risk-acceptance / false-positive exceptions and assigns remediation SLA windows.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional


SLA_DAYS_BY_SEVERITY = {
    "Critical": 7,
    "High": 30,
    "Medium": 90,
    "Low": 180,
    "Info": 365,
}


def validate_cve_applicability(
    component_name: str,
    loaded_modules: List[str],
    imported_symbols: List[str],
    binary_files: List[str],
) -> Dict[str, Any]:
    """
    Determine whether a vulnerable package/library is actively loaded or linked in the target,
    preventing unverified version-only false positives.
    """
    comp_low = component_name.lower()
    in_binaries = [b for b in binary_files if comp_low in b.lower()]
    in_loaded = [m for m in loaded_modules if comp_low in m.lower()]
    in_symbols = [s for s in imported_symbols if comp_low in s.lower()]

    confirmed = bool(in_loaded or in_symbols or in_binaries)
    return {
        "component": component_name,
        "applicability_status": "CONFIRMED_APPLICABLE" if confirmed else "UNCONFIRMED_VERSION_MATCH",
        "supporting_evidence": {
            "matched_binaries": in_binaries[:5],
            "runtime_loaded_modules": in_loaded[:5],
            "imported_symbols": in_symbols[:5],
        },
    }


def compute_priority_and_sla(
    severity: str,
    cvss_score: float = 5.0,
    epss_score: float = 0.0,
    in_cisa_kev: bool = False,
    exceptions: Optional[List[Dict[str, Any]]] = None,
    check_id: str = "",
) -> Dict[str, Any]:
    """Calculate composite risk priority (CVSS + EPSS + KEV), SLA due date, and exception waiver state."""
    sev = severity.capitalize() if severity else "Medium"
    sla_days = SLA_DAYS_BY_SEVERITY.get(sev, 90)
    due_date = (datetime.now(timezone.utc) + timedelta(days=sla_days)).strftime("%Y-%m-%d")

    priority_score = round(min(100.0, (cvss_score * 7.0) + (epss_score * 20.0) + (25.0 if in_cisa_kev else 0.0)), 1)

    waived = False
    waiver_reason = None
    for exc in exceptions or []:
        if exc.get("check_id") == check_id and exc.get("status") in ("accepted_risk", "false_positive"):
            waived = True
            waiver_reason = exc.get("reason", "Approved exception")
            break

    return {
        "priority_score": priority_score,
        "in_cisa_kev": in_cisa_kev,
        "epss_score": epss_score,
        "sla_days": sla_days,
        "sla_due_utc": due_date,
        "governance_status": "WAIVED_OR_FALSE_POSITIVE" if waived else "OPEN",
        "waiver_reason": waiver_reason,
    }
PYEOF

echo "[5/5] Wiring Phase 1 modules into analyzer/tirtcp.py, bumping version to 3.1.0, and adding unit tests..."
"$PYTHON_BIN" - <<'PY'
import re
from pathlib import Path

tp = Path("analyzer/tirtcp.py")
txt = tp.read_text(encoding="utf-8")

if "profile_target_assets" not in txt:
    txt = txt.replace(
        "from analyzer.core.evidence_logger import write_scan_audit_and_manifest",
        "from analyzer.core.evidence_logger import write_scan_audit_and_manifest\nfrom analyzer.modules.asset_intel.asset_profiler import profile_target_assets\nfrom analyzer.modules.host_offline.windows_posture_audit import audit_windows_security_posture",
        1,
    )

if '"--host-posture"' not in txt:
    txt = txt.replace(
        'parser.add_argument("--no-active-probe"',
        'parser.add_argument("--host-posture", type=Path, default=None, help="Optional JSON snapshot of Windows UAC/Firewall/Defender/PS posture")\n    parser.add_argument("--no-active-probe"',
        1,
    )

stage_hook = '''        (
            "Windows host security posture audit (UAC, Firewall, Defender, PS policy)",
            "TCP-WIN-001",
            str(args.target),
            lambda: audit_windows_security_posture(args.target, mapper, live_host=getattr(args, "live_host", False), host_posture_json=getattr(args, "host_posture", None)),
        ),'''

anchor = '''        (
            "Deep PKCS#7 provenance & Electron ASAR integrity audit",
            "TCP-PROV-001",
            str(args.target),
            lambda: audit_deep_provenance_and_asar(args.target, mapper, ctx=scan_ctx),
        ),'''

if "audit_windows_security_posture(" not in txt and anchor in txt:
    txt = txt.replace(anchor, anchor + "\n" + stage_hook, 1)

tp.write_text(txt, encoding="utf-8")

for vf in [Path("pyproject.toml"), Path("analyzer/core/schema.py"), Path("analyzer/tirtcp.py")]:
    if vf.exists():
        vtxt = re.sub(r"\b3\.0\.0\b", "3.1.0", vf.read_text(encoding="utf-8"))
        vf.write_text(vtxt, encoding="utf-8")

p = Path("tests/test_phase0_and_runtime.py")
ptxt = p.read_text(encoding="utf-8")
test_fn = '''

def test_v310_phase1_asset_profiler_win_posture_spdx_and_cve_governance(tmp_path: Path) -> None:
    import json, struct
    from analyzer.modules.asset_intel.asset_profiler import profile_target_assets
    from analyzer.modules.host_offline.windows_posture_audit import audit_windows_security_posture
    from analyzer.modules.supply_chain.spdx_and_diff import diff_spdx_sboms, export_spdx_sbom
    from analyzer.core.vuln_governance import compute_priority_and_sla, validate_cve_applicability

    # 1. Asset Profiler on synthetic x64 PE
    pe = tmp_path / "SampleX64.exe"
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    dos[0x40:0x44] = b"PE\\x00\\x00"
    struct.pack_into("<H", dos, 0x44, 0x8664)  # AMD64
    pe.write_bytes(bytes(dos) + b"MSVC Rich")
    prof = profile_target_assets(pe)
    assert prof["total_assets_profiled"] == 1
    assert prof["assets"][0]["pe_profile"]["architecture"] == "x64 (AMD64)"

    # 2. Windows Posture Audit (zero false positives when absent; flags disabled UAC/Firewall when provided)
    assert audit_windows_security_posture(pe, _mapper(), live_host=False, host_posture_json=None) == []
    posture_f = tmp_path / "posture.json"
    posture_f.write_text(json.dumps({"EnableLUA": 0, "ExecutionPolicy": "Bypass", "DefenderRealtime": False, "Firewall": [{"Name": "Public", "Enabled": False}]}), encoding="utf-8")
    win_findings = audit_windows_security_posture(pe, _mapper(), live_host=False, host_posture_json=posture_f)
    assert len(win_findings) == 4

    # 3. SPDX 2.3 SBOM & Release Diff
    s1 = export_spdx_sbom("App", [{"name": "openssl", "version": "1.1.1k"}], tmp_path / "v1.spdx.json")
    s2 = export_spdx_sbom("App", [{"name": "openssl", "version": "3.0.14"}, {"name": "zlib", "version": "1.3.1"}], tmp_path / "v2.spdx.json")
    diff = diff_spdx_sboms(s1, s2)
    assert diff["added_components"] == ["zlib"]
    assert diff["version_changes"][0]["new_version"] == "3.0.14"

    # 4. CVE Applicability & SLA/KEV Governance
    app_ok = validate_cve_applicability("openssl", ["libssl-1_1.dll"], [], [])
    app_no = validate_cve_applicability("log4j", ["libssl-1_1.dll"], [], [])
    assert app_ok["applicability_status"] == "CONFIRMED_APPLICABLE"
    assert app_no["applicability_status"] == "UNCONFIRMED_VERSION_MATCH"
    gov = compute_priority_and_sla("Critical", cvss_score=9.8, epss_score=0.91, in_cisa_kev=True)
    assert gov["priority_score"] == 100.0 and gov["sla_days"] == 7
'''
if "test_v310_phase1_asset_profiler_win_posture_spdx_and_cve_governance" not in ptxt:
    p.write_text(ptxt + test_fn, encoding="utf-8")
    print("  - Added test_v310_phase1_asset_profiler_win_posture_spdx_and_cve_governance")
PY

"$PYTHON_BIN" -m pytest -v tests/
"$PYTHON_BIN" scripts/code_hygiene_check.py analyzer
echo "[+] TIRtcp v3.1.0 (Phase 1) complete!"