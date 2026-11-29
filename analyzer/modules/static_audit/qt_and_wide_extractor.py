"""
TIRtcp UTF-16LE Wide-String & Zlib Resource Extractor
Folds both even-aligned and odd-aligned UTF-16LE strings and inflates embedded
zlib streams (e.g., Qt6 .rcc resources) with strict decompression-bomb bounds.
"""

from __future__ import annotations

import re
import zlib
from analyzer.core.self_hardening import bounded_zlib_decompress

_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_ZLIB_HDR_RE = re.compile(rb"\x78(?:\x01|\x5e|\x9c|\xda)")


def extract_normalized_text_corpus(raw: bytes, max_chunks: int = 128) -> bytes:
    if not raw:
        return b""
    parts = [raw]

    # Fold both even-offset and odd-offset UTF-16LE printable runs to ASCII
    for start_off in (0, 1):
        view = raw[start_off:]
        wide_hits = [m.group(0)[::2] for m in _UTF16_RE.finditer(view)]
        if wide_hits:
            parts.append(b"\n".join(wide_hits))

    # Inflate embedded zlib streams safely
    inflated_count = 0
    for m in _ZLIB_HDR_RE.finditer(raw):
        if inflated_count >= max_chunks:
            break
        start = m.start()
        try:
            out = bounded_zlib_decompress(raw[start : start + 524288])
            if out:
                parts.append(out)
                inflated_count += 1
        except zlib.error:
            continue

    return b"\n".join(parts)
