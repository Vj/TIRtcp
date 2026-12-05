from __future__ import annotations

"""
TIRtcp Embedded Archive, PyInstaller CArchive & PE Overlay Unpacker
Extracts packed payloads (embedded ZIP/SFX archives, PyInstaller PYZ/CArchive,
and large .rsrc / PE overlay blobs) into a temporary directory so static scanners
inspect the real inner binaries, Qt DLLs, Python/JS scripts, and config files.
"""


import io
import shutil
import struct
import tempfile
import zipfile
import zlib
from pathlib import Path
from analyzer.core.self_hardening import MAX_SINGLE_MEMBER_BYTES, MAX_TOTAL_UNPACK_BYTES, safe_resolve_child
from typing import Optional

PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"


def unpack_embedded_payloads(target_path: Path) -> Optional[Path]:
    """
    If target_path (or an .exe inside target_path) contains embedded ZIP/SFX archives
    or PyInstaller CArchive entries, extract them to a temp directory and return its Path.
    """
    if not target_path.exists():
        return None

    exe_files = [target_path] if target_path.is_file() else list(target_path.rglob("*.exe"))
    if not exe_files:
        return None

    stage_dir = Path(tempfile.mkdtemp(prefix="tirtcp_unpacked_"))
    extracted_count = 0

    for exe in exe_files[:5]:
        try:
            raw = exe.read_bytes()
        except Exception:
            continue

        # 1. Embedded ZIP / SFX / Electron / Wheel / JAR archives inside PE overlay or .rsrc
        pk_idx = raw.find(b"PK\x03\x04")
        while pk_idx != -1:
            try:
                with zipfile.ZipFile(io.BytesIO(raw[pk_idx:])) as zf:
                    names = [n for n in zf.namelist() if not n.endswith("/") and ".." not in n]
                    if names:
                        sub = stage_dir / f"{exe.stem}_zip_{pk_idx}"
                        sub.mkdir(parents=True, exist_ok=True)
                        for member in names[:400]:
                            dest = safe_resolve_child(sub, member)
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(zf.read(member))
                            extracted_count += 1
                        break
            except Exception:
                pk_idx = raw.find(b"PK\x03\x04", pk_idx + 4)

        # 2. PyInstaller CArchive (TOC) extraction
        cookie_pos = raw.rfind(PYINSTALLER_COOKIE)
        if cookie_pos != -1 and cookie_pos + 24 <= len(raw):
            try:
                # PyInstaller v2.1+ cookie struct: magic(8), pkg_len(I), toc_offset(I), toc_len(I), pyvers(I)
                _, pkg_len, toc_offset, toc_len, _ = struct.unpack(">8sIIII", raw[cookie_pos : cookie_pos + 24])
                pkg_start = (cookie_pos + 24) - pkg_len
                if 0 <= pkg_start and toc_offset + toc_len <= pkg_len:
                    toc_end = pkg_start + toc_offset + toc_len
                    pos = pkg_start + toc_offset
                    pyi_dir = stage_dir / f"{exe.stem}_pyinstaller"
                    pyi_dir.mkdir(parents=True, exist_ok=True)
                    while pos + 18 <= toc_end:
                        entry_len, dpos, dlen, ulen, cflag, typecode = struct.unpack(">IIIIBc", raw[pos : pos + 18])
                        if entry_len <= 18 or pos + entry_len > toc_end:
                            break
                        name_bytes = raw[pos + 18 : pos + entry_len].rstrip(b"\x00")
                        name = name_bytes.decode("utf-8", errors="ignore")
                        pos += entry_len
                        if not name or ".." in name or typecode in (b"d", b"o"):
                            continue
                        blob = raw[pkg_start + dpos : pkg_start + dpos + dlen]
                        if cflag == 1:
                            try:
                                blob = zlib.decompress(blob)
                            except Exception:
                                continue
                        out_f = pyi_dir / (name if "." in Path(name).name else f"{name}.pyc")
                        out_f.parent.mkdir(parents=True, exist_ok=True)
                        out_f.write_bytes(blob)
                        extracted_count += 1
            except (OSError, ValueError):
                continue

    if extracted_count == 0:
        shutil.rmtree(stage_dir, ignore_errors=True)
        return None

    return stage_dir
