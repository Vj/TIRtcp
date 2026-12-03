from __future__ import annotations

import socket
import struct
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

SMB2_DIALECT_NAMES = {
    0x0202: "SMB 2.0.2",
    0x0210: "SMB 2.1",
    0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2",
    0x0311: "SMB 3.1.1",
}


def _build_smbv1_negotiate() -> bytes:
    # SMBv1 Negotiate Protocol Request advertising NT LM 0.12
    dialect = b"\x02NT LM 0.12\x00"
    header = (
        b"\xffSMB\x72" + b"\x00" * 4 + b"\x18" + struct.pack("<H", 0xC853)
        + b"\x00" * 12 + struct.pack("<HHHH", 0, 0xFEFF, 0, 0)
    )
    body = b"\x00" + struct.pack("<H", len(dialect)) + dialect
    pkt = header + body
    return b"\x00" + struct.pack(">I", len(pkt))[1:] + pkt


def _build_smb2_negotiate() -> bytes:
    # SMB2/3 Negotiate Request (MS-SMB2 2.2.3)
    dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
    hdr = (
        b"\xfeSMB"
        + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, 0, 1, 0, 0, 0, 0xFEFF, 0, 0, b"\x00" * 16)
    )
    body = struct.pack("<HHHI16sII", 36, len(dialects), 1, 0, b"\x11" * 16, 0x00000040, 0)
    body += b"".join(struct.pack("<H", d) for d in dialects)
    pkt = hdr + body
    return b"\x00" + struct.pack(">I", len(pkt))[1:] + pkt


def probe_smb_host_live(host: str, port: int = 445, timeout: float = 2.5) -> Dict[str, Any]:
    """Read-only SMBv1 and SMB2/3 protocol negotiation probe (zero authentication or exploitation)."""
    info: Dict[str, Any] = {
        "host": host,
        "port": port,
        "reachable": False,
        "smbv1_supported": False,
        "smb_dialect": "unknown",
        "signing_enabled": None,
        "signing_required": None,
        "encryption_supported": None,
    }
    # 1. SMBv1 check
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_build_smbv1_negotiate())
            resp = sock.recv(1024)
            if len(resp) >= 8:
                info["reachable"] = True
                if resp[4:8] == b"\xffSMB":
                    info["smbv1_supported"] = True
    except OSError:
        return info

    # 2. SMB2/3 negotiation
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_build_smb2_negotiate())
            resp = sock.recv(2048)
            if len(resp) >= 92 and resp[4:8] == b"\xfeSMB":
                info["reachable"] = True
                sec_mode = struct.unpack_from("<H", resp, 4 + 64 + 2)[0]
                dialect = struct.unpack_from("<H", resp, 4 + 64 + 4)[0]
                caps = struct.unpack_from("<I", resp, 4 + 64 + 24)[0]
                info["signing_enabled"] = bool(sec_mode & 0x0001)
                info["signing_required"] = bool(sec_mode & 0x0002)
                info["smb_dialect"] = SMB2_DIALECT_NAMES.get(dialect, f"0x{dialect:04x}")
                info["encryption_supported"] = bool(caps & 0x00000040) or dialect >= 0x0300
    except (OSError, struct.error):
        pass
    return info


def evaluate_smb_record(record: Dict[str, Any]) -> List[Finding]:
    """Evaluate a live or offline SMB posture record and emit structured TIRtcp findings."""
    findings: List[Finding] = []
    host = str(record.get("host") or record.get("ip") or "unknown-host")
    hostname = str(record.get("hostname") or host)
    port = int(record.get("port") or 445)
    asset = f"{hostname} ({host}:{port})"
    ts = datetime.now(timezone.utc).isoformat()

    if not record.get("reachable", True):
        return [
            Finding(
                check_id="TIRNET-SMB-000",
                title="SMB Service Unreachable During Assessment",
                category="TIRnet SMB Security",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=asset,
                summary=f"TCP/{port} SMB service on {asset} was unreachable or filtered.",
                evidence={"target_ip": host, "hostname": hostname, "port": port, "service": "smb", "timestamp_utc": ts},
            )
        ]

    # 1. SMB Signing not required (CWE-345 / Relay enabler)
    signing_req = record.get("signing_required")
    signing_en = record.get("signing_enabled")
    if signing_req is False:
        findings.append(
            Finding(
                check_id="TIRNET-SMB-001",
                title="SMB Message Signing Not Required",
                category="TIRnet SMB Security",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=asset,
                summary=(
                    f"SMB service on {asset} negotiates {record.get('smb_dialect', 'SMB2+')} with "
                    f"signing_enabled={signing_en}, signing_required=False, exposing the host to NTLM relay and tampering (CWE-345)."
                ),
                evidence={
                    "target_ip": host,
                    "hostname": hostname,
                    "port": port,
                    "service": "smb",
                    "expected_config": "signing_required=True",
                    "actual_config": f"signing_enabled={signing_en}, signing_required={signing_req}",
                    "smb_dialect": record.get("smb_dialect"),
                    "cwe": "CWE-345",
                    "cvss": 7.5,
                    "detection_method": "smb2_negotiate_protocol",
                    "timestamp_utc": ts,
                },
                remediation="Enable GPO 'Microsoft network server: Digitally sign communications (always)' across all domain servers and workstations.",
            )
        )
    elif signing_req is True:
        findings.append(
            Finding(
                check_id="TIRNET-SMB-001",
                title="SMB Message Signing Enforced",
                category="TIRnet SMB Security",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=asset,
                summary=f"SMB signing is required on {asset} ({record.get('smb_dialect', 'SMB2+')}).",
                evidence={"target_ip": host, "hostname": hostname, "port": port, "signing_required": True, "timestamp_utc": ts},
            )
        )

    # 2. Legacy SMBv1 Enabled
    if record.get("smbv1_supported") is True:
        findings.append(
            Finding(
                check_id="TIRNET-SMB-002",
                title="Legacy SMBv1 Protocol Enabled",
                category="TIRnet SMB Security",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=asset,
                summary=f"Host {asset} accepts legacy SMBv1 negotiations, increasing exposure to legacy protocol weaknesses (CWE-327).",
                evidence={
                    "target_ip": host,
                    "hostname": hostname,
                    "port": port,
                    "service": "smb",
                    "expected_config": "smbv1_supported=False",
                    "actual_config": "smbv1_supported=True",
                    "cwe": "CWE-327",
                    "cvss": 8.1,
                    "timestamp_utc": ts,
                },
                remediation="Disable SMBv1 via Set-SmbServerConfiguration -EnableSMB1Protocol $false and remove the FS-SMB1 Windows feature.",
            )
        )

    # 3. SMB Encryption Not Supported / Disabled
    if record.get("encryption_supported") is False:
        findings.append(
            Finding(
                check_id="TIRNET-SMB-003",
                title="SMB Encryption Not Supported or Disabled",
                category="TIRnet SMB Security",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_asset=asset,
                summary=f"SMB service on {asset} does not advertise SMB 3.x encryption capabilities (CWE-319).",
                evidence={
                    "target_ip": host,
                    "hostname": hostname,
                    "port": port,
                    "expected_config": "SMB 3.x encryption supported/enabled",
                    "actual_config": f"dialect={record.get('smb_dialect')}, encryption_supported=False",
                    "cwe": "CWE-319",
                    "cvss": 5.3,
                    "timestamp_utc": ts,
                },
                remediation="Upgrade to SMB 3.0+ and enable EncryptData on sensitive shares (Set-SmbShare -EncryptData $true).",
            )
        )

    # 4. Guest Access, Null Sessions & Overly Permissive Shares
    if record.get("guest_access") is True or record.get("null_session_allowed") is True:
        findings.append(
            Finding(
                check_id="TIRNET-SMB-004",
                title="SMB Anonymous / Null Session or Guest Access Permitted",
                category="TIRnet SMB Security",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=asset,
                summary=(
                    f"SMB service on {asset} permits unauthenticated access "
                    f"(guest_access={record.get('guest_access')}, null_session_allowed={record.get('null_session_allowed')}) (CWE-287)."
                ),
                evidence={
                    "target_ip": host,
                    "hostname": hostname,
                    "port": port,
                    "guest_access": record.get("guest_access"),
                    "null_session_allowed": record.get("null_session_allowed"),
                    "cwe": "CWE-287",
                    "cvss": 7.5,
                    "timestamp_utc": ts,
                },
                remediation="Disable the Guest account, disable insecure guest logons, and set RestrictAnonymous=1 and RestrictAnonymousSAM=1.",
            )
        )

    risky_shares = []
    for sh in record.get("shares") or []:
        perms = str(sh.get("permissions", "")).lower()
        principal = str(sh.get("principal", "")).lower()
        if any(p in principal for p in ("everyone", "anonymous", "authenticated users", "domain users")) and any(
            r in perms for r in ("write", "full", "change", "modify")
        ):
            risky_shares.append(sh)
    if risky_shares:
        findings.append(
            Finding(
                check_id="TIRNET-SMB-005",
                title="Overly Permissive SMB Share Permissions Detected",
                category="TIRnet SMB Security",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=asset,
                summary=f"{len(risky_shares)} SMB share(s) on {asset} grant Write/Full permissions to broad groups (Everyone/Authenticated Users/Domain Users) (CWE-732).",
                evidence={"target_ip": host, "hostname": hostname, "risky_shares": risky_shares[:20], "cwe": "CWE-732", "cvss": 7.3, "timestamp_utc": ts},
                remediation="Remove Everyone/Authenticated Users write access from SMB shares and enforce least-privilege NTFS + Share ACLs.",
            )
        )

    return findings


def audit_smb_hosts(
    hosts: List[Dict[str, Any]],
    offline_records: Optional[List[Dict[str, Any]]] = None,
    timeout: float = 2.5,
) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    records: List[Dict[str, Any]] = []
    findings: List[Finding] = []
    if offline_records is not None:
        records = list(offline_records)
    else:
        for h in hosts:
            if 445 in (h.get("open_ports") or []):
                rec = probe_smb_host_live(h["ip"], 445, timeout=timeout)
                rec["hostname"] = h.get("hostname") or h["ip"]
                records.append(rec)
    for rec in records:
        findings.extend(evaluate_smb_record(rec))
    return records, findings
