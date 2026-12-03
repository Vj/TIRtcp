from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

TLS_PORTS = (443, 636, 3269, 3389, 5986, 8443, 18443)
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ADH", "AECDH")


def probe_tls_endpoint_live(host: str, port: int, hostname: Optional[str] = None, timeout: float = 3.0) -> Dict[str, Any]:
    """Inspect TLS protocol version, negotiated cipher, and X.509 certificate metadata safely."""
    sni = hostname or host
    rec: Dict[str, Any] = {
        "host": host,
        "hostname": sni,
        "port": port,
        "reachable": False,
        "protocols_supported": [],
        "negotiated_cipher": "",
        "cert_expired": False,
        "self_signed": False,
        "hostname_mismatch": False,
        "key_bits": None,
        "not_after": "",
    }
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                rec["reachable"] = True
                proto = tls_sock.version() or ""
                if proto:
                    rec["protocols_supported"].append(proto)
                cipher = tls_sock.cipher()
                if cipher:
                    rec["negotiated_cipher"] = cipher[0]
                    rec["key_bits"] = cipher[2]
                cert = tls_sock.getpeercert() or {}
                if cert:
                    subj = cert.get("subject", ())
                    iss = cert.get("issuer", ())
                    if subj and iss and subj == iss:
                        rec["self_signed"] = True
                    not_after = cert.get("notAfter", "")
                    rec["not_after"] = not_after
                    if not_after:
                        try:
                            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            rec["cert_expired"] = exp < datetime.now(timezone.utc)
                        except ValueError:
                            pass
    except OSError:
        return rec

    # Check if system CA validation / hostname verification passes
    vctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with vctx.wrap_socket(raw_sock, server_hostname=sni):
                pass
    except ssl.SSLCertVerificationError as verr:
        msg = str(verr).lower()
        if "self-signed" in msg or "self signed" in msg:
            rec["self_signed"] = True
        if "hostname" in msg or "ip address mismatch" in msg:
            rec["hostname_mismatch"] = True
        if "expired" in msg:
            rec["cert_expired"] = True
    except OSError:
        pass
    return rec


def evaluate_tls_record(rec: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    if not rec.get("reachable", True):
        return findings

    host = str(rec.get("host") or "unknown")
    hostname = str(rec.get("hostname") or host)
    port = int(rec.get("port") or 443)
    asset = f"tls://{hostname}:{port}"
    ts = datetime.now(timezone.utc).isoformat()
    protos = [str(p) for p in (rec.get("protocols_supported") or [])]
    cipher = str(rec.get("negotiated_cipher") or "")

    legacy = [p for p in protos if any(tok in p.upper() for tok in ("TLSV1.0", "TLS 1.0", "TLSV1.1", "TLS 1.1", "SSLV3", "SSLV2", "TLSV1"))]
    legacy = [p for p in legacy if "1.2" not in p and "1.3" not in p]
    weak_cipher = any(tok in cipher.upper() for tok in WEAK_CIPHER_TOKENS)
    weak_key = rec.get("rsa_key_bits") is not None and int(rec["rsa_key_bits"]) < 2048

    issues: List[str] = []
    if legacy:
        issues.append(f"Deprecated TLS protocol(s): {', '.join(legacy)}")
    if weak_cipher:
        issues.append(f"Weak cipher suite: {cipher}")
    if rec.get("cert_expired"):
        issues.append(f"Expired certificate (notAfter={rec.get('not_after')})")
    if rec.get("self_signed"):
        issues.append("Self-signed / untrusted certificate")
    if rec.get("hostname_mismatch"):
        issues.append("Certificate hostname/SAN mismatch")
    if weak_key:
        issues.append(f"Weak certificate key size ({rec.get('rsa_key_bits')} bits < 2048)")

    if issues:
        sev = Severity.HIGH if (legacy or weak_cipher or rec.get("cert_expired") or weak_key) else Severity.MEDIUM
        findings.append(
            Finding(
                check_id="TIRNET-TLS-001",
                title="Internal TLS/SSL Encryption or Certificate Weakness",
                category="TIRnet TLS & Encryption",
                status=FindingStatus.FAIL,
                severity=sev,
                confidence=Confidence.HIGH,
                affected_asset=asset,
                summary=f"TLS posture weaknesses detected on {asset}: {'; '.join(issues)} (CWE-326/CWE-295).",
                evidence={
                    "target_ip": host,
                    "hostname": hostname,
                    "port": port,
                    "protocols_supported": protos,
                    "negotiated_cipher": cipher,
                    "issues": issues,
                    "expected_config": "TLS 1.2/1.3 only, AEAD ciphers, valid internal-CA certificate >= 2048-bit RSA/ECDSA",
                    "actual_config": "; ".join(issues),
                    "cwe": "CWE-326",
                    "cvss": 7.4 if sev == Severity.HIGH else 5.3,
                    "timestamp_utc": ts,
                },
                remediation="Disable TLS 1.0/1.1 and weak ciphers via SCHANNEL/service config; deploy valid internal PKI certificates with matching SANs and >= 2048-bit keys.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="TIRNET-TLS-001",
                title="Internal TLS Configuration Meets Baseline",
                category="TIRnet TLS & Encryption",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=asset,
                summary=f"{asset} uses modern TLS ({', '.join(protos) or 'TLS 1.2+'}) with a valid certificate.",
                evidence={"target_ip": host, "hostname": hostname, "port": port, "protocols_supported": protos, "cipher": cipher, "timestamp_utc": ts},
            )
        )
    return findings


def audit_internal_tls(
    hosts: List[Dict[str, Any]],
    offline_records: Optional[List[Dict[str, Any]]] = None,
    timeout: float = 3.0,
) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    records: List[Dict[str, Any]] = []
    findings: List[Finding] = []
    if offline_records is not None:
        records = list(offline_records)
    else:
        for h in hosts:
            for p in h.get("open_ports") or []:
                if int(p) in TLS_PORTS:
                    records.append(probe_tls_endpoint_live(h["ip"], int(p), hostname=h.get("hostname"), timeout=timeout))
    for r in records:
        findings.extend(evaluate_tls_record(r))
    return records, findings
