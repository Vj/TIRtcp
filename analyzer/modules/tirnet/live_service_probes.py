from __future__ import annotations

import socket
import struct
from typing import Any, Dict, List


def probe_rdp_nla_live(host: str, port: int = 3389, hostname: str = "", timeout: float = 2.5) -> Dict[str, Any]:
    """Read-only X.224 RDP negotiation check for Network Level Authentication (NLA)."""
    rec: Dict[str, Any] = {
        "service": "rdp",
        "host": host,
        "hostname": hostname or host,
        "port": port,
        "reachable": False,
        "nla_required": None,
        "detail": "",
    }
    cookie = b"Cookie: mstshash=audit\r\n"
    neg_req = struct.pack("<BBHI", 0x01, 0x00, 0x0008, 0x00000000)
    x224 = bytes([6 + len(cookie) + len(neg_req), 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00]) + cookie + neg_req
    tpkt = struct.pack(">BBH", 0x03, 0x00, 4 + len(x224)) + x224

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(tpkt)
            resp = sock.recv(512)
            if len(resp) >= 11 and resp[0] == 0x03:
                rec["reachable"] = True
                if len(resp) >= 19:
                    neg_type = resp[11]
                    neg_val = struct.unpack_from("<I", resp, 15)[0]
                    if neg_type == 0x03 and neg_val in (0x00000005, 0x00000006):
                        rec["nla_required"] = True
                        rec["detail"] = f"RDP_NEG_FAILURE code=0x{neg_val:02x} (NLA required)"
                    elif neg_type == 0x02:
                        rec["nla_required"] = bool(neg_val & 0x00000002)
                        rec["detail"] = f"RDP_NEG_RSP selectedProtocol=0x{neg_val:02x}"
                    else:
                        rec["nla_required"] = False
                        rec["detail"] = f"RDP response type=0x{neg_type:02x} val=0x{neg_val:02x}"
                else:
                    rec["nla_required"] = False
                    rec["detail"] = "Accepted legacy X.224 CC without NLA block"
    except OSError as exc:
        rec["detail"] = str(exc)
    return rec


def probe_mssql_prelogin_live(host: str, port: int = 1433, hostname: str = "", timeout: float = 2.5) -> Dict[str, Any]:
    """Read-only MS-TDS Pre-Login probe checking server ENCRYPTION flag."""
    rec: Dict[str, Any] = {
        "service": "mssql",
        "host": host,
        "hostname": hostname or host,
        "port": port,
        "reachable": False,
        "force_encryption": None,
        "encryption_flag": None,
    }
    opt_table = struct.pack(">BHH", 0x00, 11, 6) + struct.pack(">BHH", 0x01, 17, 1) + b"\xff"
    opt_data = b"\x0f\x00\x00\x00\x00\x00" + b"\x00"
    payload = opt_table + opt_data
    pkt = struct.pack(">BBHHBB", 0x12, 0x01, 8 + len(payload), 0, 0, 0) + payload

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(pkt)
            resp = sock.recv(1024)
            if len(resp) >= 14 and resp[0] == 0x04:
                rec["reachable"] = True
                body = resp[8:]
                pos = 0
                while pos < len(body):
                    tok = body[pos]
                    if tok == 0xFF or pos + 5 > len(body):
                        break
                    opt_off, opt_len = struct.unpack_from(">HH", body, pos + 1)
                    if tok == 0x01 and opt_len >= 1 and opt_off < len(body):
                        enc_val = body[opt_off]
                        rec["encryption_flag"] = enc_val
                        rec["force_encryption"] = enc_val in (0x01, 0x03)
                        break
                    pos += 5
    except OSError:
        pass
    return rec


def probe_winrm_live(host: str, port: int = 5985, hostname: str = "", timeout: float = 2.5) -> Dict[str, Any]:
    """Read-only HTTP probe on WinRM checking unencrypted exposure and Basic auth."""
    rec: Dict[str, Any] = {
        "service": "winrm",
        "host": host,
        "hostname": hostname or host,
        "port": port,
        "reachable": False,
        "http_enabled": False,
        "basic_auth": False,
        "auth_schemes": [],
    }
    req = f"POST /wsman HTTP/1.1\r\nHost: {hostname or host}:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii")
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(req)
            raw = sock.recv(2048).decode("utf-8", errors="replace")
            if raw.startswith("HTTP/"):
                rec["reachable"] = True
                rec["http_enabled"] = (port == 5985)
                schemes: List[str] = []
                for line in raw.splitlines():
                    if line.lower().startswith("www-authenticate:"):
                        val = line.split(":", 1)[1].strip()
                        schemes.append(val)
                        if "basic" in val.lower():
                            rec["basic_auth"] = True
                rec["auth_schemes"] = schemes
    except OSError:
        pass
    return rec


def probe_dns_recursion_live(host: str, port: int = 53, hostname: str = "", timeout: float = 2.0) -> Dict[str, Any]:
    """Read-only UDP DNS query checking Recursion Available (RA) flag."""
    rec: Dict[str, Any] = {
        "service": "dns",
        "host": host,
        "hostname": hostname or host,
        "port": port,
        "reachable": False,
        "open_recursion": False,
    }
    query = struct.pack(">HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (host, port))
            resp, _ = sock.recvfrom(512)
            if len(resp) >= 12 and struct.unpack_from(">H", resp, 0)[0] == 0x1337:
                rec["reachable"] = True
                flags = struct.unpack_from(">H", resp, 2)[0]
                rec["open_recursion"] = bool(flags & 0x0080)
    except OSError:
        pass
    return rec


def probe_discovered_services_live(hosts: List[Dict[str, Any]], timeout: float = 2.5) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for h in hosts or []:
        ip = str(h.get("ip") or "")
        hn = str(h.get("hostname") or ip)
        ports = {int(p) for p in (h.get("open_ports") or [])}
        if not ip:
            continue
        if 3389 in ports:
            r = probe_rdp_nla_live(ip, 3389, hn, timeout=timeout)
            if r["reachable"]:
                results.append(r)
        if 1433 in ports:
            r = probe_mssql_prelogin_live(ip, 1433, hn, timeout=timeout)
            if r["reachable"]:
                results.append(r)
        if 5985 in ports:
            r = probe_winrm_live(ip, 5985, hn, timeout=timeout)
            if r["reachable"]:
                results.append(r)
        if 53 in ports:
            r = probe_dns_recursion_live(ip, 53, hn, timeout=timeout)
            if r["reachable"]:
                results.append(r)
    return results
