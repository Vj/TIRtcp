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
