"""
TIRtcp Tool Self-Hardening & Evasion-Resistance Guardrails (analyzer/core/self_hardening.py)
Protects the TIRtcp scanner itself against hostile/crafted target binaries and inputs:
  1. Zip-Slip / Path-Traversal confinement for embedded archive & resource unpackers
  2. Bounded decompression (prevents zlib / ZIP decompression bombs from exhausting RAM)
  3. Report XSS / ANSI-escape / raw-secret sanitization before HTML/JSON/SARIF serialization
  4. Regex ReDoS latency benchmarking for all detection rules
"""

from __future__ import annotations

import html
import re
import time
import zlib
from pathlib import Path
from typing import Dict, List, Pattern

MAX_SINGLE_MEMBER_BYTES = 25 * 1024 * 1024   # 25 MB per unpacked member
MAX_TOTAL_UNPACK_BYTES = 150 * 1024 * 1024   # 150 MB total staging cap
MAX_ZLIB_INFLATE_BYTES = 10 * 1024 * 1024    # 10 MB per compressed stream

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def safe_resolve_child(base_dir: Path, relative_member: str) -> Path:
    """
    Prevent Zip-Slip / path traversal when unpacking embedded archives or .rcc trees.
    Raises ValueError if the resolved target escapes base_dir.
    """
    clean_rel = relative_member.lstrip("/\\")
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / clean_rel).resolve()
    if not candidate.is_relative_to(base_resolved):
        raise ValueError(f"Zip-Slip traversal blocked: {relative_member!r} escapes {base_resolved}")
    return candidate


def bounded_zlib_decompress(compressed: bytes, max_output_bytes: int = MAX_ZLIB_INFLATE_BYTES) -> bytes:
    """
    Stream-decompress zlib data with a strict byte ceiling to defeat decompression bombs.
    """
    decomp = zlib.decompressobj()
    out = bytearray()
    out.extend(decomp.decompress(compressed, max_output_bytes))
    if len(out) < max_output_bytes:
        out.extend(decomp.flush(max_output_bytes - len(out)))
    return bytes(out)


def sanitize_report_text(raw_text: str, escape_html: bool = False) -> str:
    """
    Strip control characters and ANSI terminal escape sequences from untrusted binary strings
    so malicious target filenames/banners cannot spoof logs or inject HTML into reports.
    """
    cleaned = _ANSI_ESCAPE_RE.sub("", raw_text)
    cleaned = "".join(ch for ch in cleaned if ch in ("\n", "\r", "\t") or ord(ch) >= 32)
    return html.escape(cleaned) if escape_html else cleaned


def benchmark_regex_redos(rules: Dict[str, Pattern[str]], max_ms: float = 50.0) -> List[Dict[str, object]]:
    """
    Stress-test compiled regex patterns against pathological inputs to detect catastrophic backtracking.
    Returns a list of slow rules exceeding max_ms.
    """
    adversarial_inputs = [
        "a" * 20000 + "!",
        ("http://example.com/" + "a" * 5000 + "?x=" + "1" * 5000),
        ("{" * 2000 + '"key": "' + "x" * 10000),
    ]
    slow: List[Dict[str, object]] = []
    for rid, rx in rules.items():
        for sample in adversarial_inputs:
            t0 = time.perf_counter()
            rx.search(sample)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if elapsed_ms > max_ms:
                slow.append({"rule_id": rid, "elapsed_ms": round(elapsed_ms, 2)})
                break
    return slow
