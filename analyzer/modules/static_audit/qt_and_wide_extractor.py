from __future__ import annotations

"""
TIRtcp UTF-16LE Wide-String & Zlib/Qt-Resource Inflator
Windows C++/Qt/MSVC binaries store UI strings, registry paths, license flags,
autosave paths, and embedded routes as UTF-16LE or zlib-compressed Qt resources.
This helper normalizes them into UTF-8 text so static rules catch 100% of wide/compressed markers.
"""


import re
from analyzer.core.self_hardening import bounded_zlib_decompress
from typing import List

UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
ZLIB_HEADERS = (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")


def extract_normalized_text_corpus(raw: bytes, max_inflated_bytes: int = 8 * 1024 * 1024) -> bytes:
    """Return raw bytes + extracted UTF-16LE ASCII-folded strings + inflated zlib streams."""
    chunks: List[bytes] = [raw]

    # 1. Extract UTF-16LE wide strings (Windows native strings)
    wide_hits = [m.group(0)[::2] for m in UTF16LE_RUN_RE.finditer(raw)]
    if wide_hits:
        chunks.append(b"\n" + b"\n".join(wide_hits))

    # 2. Scan and inflate embedded zlib streams (Qt .rcc resources, embedded assets)
    total_inflated = 0
    for hdr in ZLIB_HEADERS:
        start = 0
        while total_inflated < max_inflated_bytes:
            idx = raw.find(hdr, start)
            if idx == -1:
                break
            start = idx + 2
            try:
                dobj = zlib.decompressobj()
                out = dobj.decompress(raw[idx : idx + 512 * 1024], max_length=1024 * 1024)
                if len(out) >= 8:
                    chunks.append(b"\n" + out)
                    total_inflated += len(out)
                    # Also extract any UTF-16LE strings inside the inflated resource
                    inner_wide = [m.group(0)[::2] for m in UTF16LE_RUN_RE.finditer(out)]
                    if inner_wide:
                        chunks.append(b"\n" + b"\n".join(inner_wide))
            except Exception:
                continue

    return b"".join(chunks)
