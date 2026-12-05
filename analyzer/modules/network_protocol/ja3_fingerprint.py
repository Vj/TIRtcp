from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}
DEFAULT_BLOCKLIST_PATH = Path("config/ja3_blocklist.json")


def _is_grease(v: int) -> bool:
    return v in GREASE_VALUES


def _parse_extensions(body: bytes, pos: int, is_server: bool):
    ext_types: List[int] = []
    curves: List[int] = []
    point_formats: List[int] = []
    if pos + 2 > len(body):
        return ext_types, curves, point_formats
    ext_total_len = struct.unpack_from("!H", body, pos)[0]
    pos += 2
    end = min(pos + ext_total_len, len(body))
    while pos + 4 <= end:
        etype, elen = struct.unpack_from("!HH", body, pos)
        ebody = body[pos + 4: pos + 4 + elen]
        pos += 4 + elen
        if not _is_grease(etype):
            ext_types.append(etype)
        if etype == 10 and not is_server and len(ebody) >= 2:
            n = struct.unpack_from("!H", ebody, 0)[0]
            for i in range(0, min(n, len(ebody) - 2), 2):
                val = struct.unpack_from("!H", ebody, 2 + i)[0]
                if not _is_grease(val):
                    curves.append(val)
        if etype == 11 and not is_server and len(ebody) >= 1:
            n = ebody[0]
            point_formats.extend(ebody[1: 1 + n])
    return ext_types, curves, point_formats


def compute_ja3(client_hello_payload: bytes) -> Optional[Dict[str, Any]]:
    try:
        if len(client_hello_payload) < 9 or client_hello_payload[0] != 0x16:
            return None
        body = client_hello_payload[5:]
        if not body or body[0] != 0x01:
            return None
        hs = body[4:]
        version = struct.unpack_from("!H", hs, 0)[0]
        pos = 2 + 32
        sid_len = hs[pos]; pos += 1 + sid_len
        cs_len = struct.unpack_from("!H", hs, pos)[0]; pos += 2
        raw_ciphers = [struct.unpack_from("!H", hs, pos + i)[0] for i in range(0, cs_len, 2)]
        ciphers = [c for c in raw_ciphers if not _is_grease(c)]
        pos += cs_len
        comp_len = hs[pos]; pos += 1 + comp_len
        ext_types, curves, point_formats = _parse_extensions(hs, pos, is_server=False)
        ja3_str = "{v},{c},{e},{cu},{pf}".format(
            v=version,
            c="-".join(str(x) for x in ciphers),
            e="-".join(str(x) for x in ext_types),
            cu="-".join(str(x) for x in curves),
            pf="-".join(str(x) for x in point_formats),
        )
        return {"ja3_string": ja3_str, "ja3_hash": hashlib.md5(ja3_str.encode("ascii")).hexdigest(), "tls_version": version}
    except (IndexError, struct.error):
        return None


def compute_ja3s(server_hello_payload: bytes) -> Optional[Dict[str, Any]]:
    try:
        if len(server_hello_payload) < 9 or server_hello_payload[0] != 0x16:
            return None
        body = server_hello_payload[5:]
        if not body or body[0] != 0x02:
            return None
        hs = body[4:]
        version = struct.unpack_from("!H", hs, 0)[0]
        pos = 2 + 32
        sid_len = hs[pos]; pos += 1 + sid_len
        cipher = struct.unpack_from("!H", hs, pos)[0]; pos += 2
        pos += 1
        ext_types, _, _ = _parse_extensions(hs, pos, is_server=True)
        ja3s_str = "{v},{c},{e}".format(v=version, c=cipher, e="-".join(str(x) for x in ext_types))
        return {"ja3s_string": ja3s_str, "ja3s_hash": hashlib.md5(ja3s_str.encode("ascii")).hexdigest(), "tls_version": version}
    except (IndexError, struct.error):
        return None


def _load_blocklist(path: Path = DEFAULT_BLOCKLIST_PATH) -> Dict[str, str]:
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {}


def audit_ja3_fingerprints(
    client_hellos: List[bytes], server_hellos: Optional[List[bytes]] = None, endpoint_label: str = "capture"
) -> List[Finding]:
    findings: List[Finding] = []
    blocklist = _load_blocklist()
    computed = [c for c in (compute_ja3(ch) for ch in client_hellos) if c]
    if not computed:
        findings.append(
            Finding(
                check_id="TCP-NET-010",
                title="JA3 Fingerprinting ? No Parseable ClientHello Found",
                category="Network & Protocol",
                status=FindingStatus.NOT_ASSESSED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_asset=endpoint_label,
                summary="No ClientHello records could be parsed from the supplied capture.",
                evidence={},
            )
        )
        return findings
    distinct_hashes = sorted({c["ja3_hash"] for c in computed})
    hits = [(c["ja3_hash"], blocklist[c["ja3_hash"]]) for c in computed if c["ja3_hash"] in blocklist]
    if hits:
        findings.append(
            Finding(
                check_id="TCP-NET-010",
                title="JA3 Fingerprint Matches Known Suspicious/Tooling Client",
                category="Network & Protocol",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_asset=endpoint_label,
                summary=f"{len(hits)} captured ClientHello(s) matched the offline JA3 blocklist.",
                evidence={"matches": [{"ja3_hash": h, "label": lbl} for h, lbl in hits][:10]},
                remediation="Confirm which process generated this traffic; investigate if unexpected.",
            )
        )
    findings.append(
        Finding(
            check_id="TCP-NET-010",
            title="JA3 Client Fingerprint Baseline",
            category="Network & Protocol",
            status=FindingStatus.OBSERVATION,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_asset=endpoint_label,
            summary=f"{len(computed)} ClientHello(s) analyzed, producing {len(distinct_hashes)} distinct JA3 hash(es).",
            evidence={"ja3_hashes": distinct_hashes[:10]},
        )
    )
    return findings
