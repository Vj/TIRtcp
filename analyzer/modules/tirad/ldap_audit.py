from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

# LDAPv3 Anonymous Simple Bind Request (MessageID=1, version=3, empty DN, empty password)
LDAP_ANON_BIND_REQ = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"


def probe_ldap_dc_live(dc_host: str, timeout: float = 2.5) -> Dict[str, Any]:
    """Read-only LDAP (389) and LDAPS (636) availability and anonymous bind check."""
    rec: Dict[str, Any] = {
        "host": dc_host,
        "hostname": dc_host,
        "ldap_389_open": False,
        "ldaps_636_open": False,
        "anonymous_bind_allowed": False,
        "ldaps_cert_valid": None,
        "ldap_signing_required": None,
        "channel_binding_enforced": None,
        "simple_bind_cleartext_allowed": None,
    }
    # Check LDAP 389 + Anonymous Bind
    try:
        with socket.create_connection((dc_host, 389), timeout=timeout) as sock:
            sock.settimeout(timeout)
            rec["ldap_389_open"] = True
            sock.sendall(LDAP_ANON_BIND_REQ)
            resp = sock.recv(512)
            # LDAP BindResponse tag 0x61 with resultCode ENUMERATED 0 (0x0a 0x01 0x00)
            if b"\x61" in resp and b"\x0a\x01\x00" in resp:
                rec["anonymous_bind_allowed"] = True
    except OSError:
        pass

    # Check LDAPS 636 + Cert Validation
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((dc_host, 636), timeout=timeout) as raw_sock:
            rec["ldaps_636_open"] = True
            with ctx.wrap_socket(raw_sock, server_hostname=dc_host):
                rec["ldaps_cert_valid"] = True
    except ssl.SSLCertVerificationError:
        rec["ldaps_636_open"] = True
        rec["ldaps_cert_valid"] = False
    except OSError:
        pass
    return rec


def evaluate_ldap_records(records: List[Dict[str, Any]]) -> List[Finding]:
    """Evaluate live or offline LDAP/LDAPS DC configuration records."""
    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()

    for rec in records or []:
        host = str(rec.get("hostname") or rec.get("host") or "domain-controller")

        if rec.get("anonymous_bind_allowed") is True:
            findings.append(
                Finding(
                    check_id="TIRAD-LDAP-001",
                    title="Anonymous LDAP Directory Access Permitted",
                    category="TIRad LDAP Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=f"ldap://{host}:389",
                    summary=f"Domain Controller '{host}' accepts anonymous LDAP binds, potentially exposing directory metadata (CWE-287).",
                    evidence={"hostname": host, "port": 389, "anonymous_bind_allowed": True, "cwe": "CWE-287", "cvss": 5.3, "timestamp_utc": ts},
                    remediation="Disable anonymous LDAP operations via dSHeuristics and require authenticated binds for all directory queries.",
                )
            )

        if rec.get("ldap_signing_required") is False:
            findings.append(
                Finding(
                    check_id="TIRAD-LDAP-002",
                    title="LDAP Server Signing Not Required on Domain Controller",
                    category="TIRad LDAP Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=f"ldap://{host}:389",
                    summary=f"Domain Controller '{host}' does not enforce LDAP signing (LDAPServerIntegrity < 2), enabling LDAP relay and MITM tampering (CWE-345).",
                    evidence={
                        "hostname": host,
                        "port": 389,
                        "expected_config": "LDAPServerIntegrity=2 (Require signing)",
                        "actual_config": "ldap_signing_required=False",
                        "cwe": "CWE-345",
                        "cvss": 8.1,
                        "timestamp_utc": ts,
                    },
                    remediation="Configure 'Domain controller: LDAP server signing requirements' to 'Require signing' via Default Domain Controllers Policy.",
                )
            )

        if rec.get("channel_binding_enforced") is False:
            findings.append(
                Finding(
                    check_id="TIRAD-LDAP-003",
                    title="LDAP Channel Binding (CBT) Not Enforced on Domain Controller",
                    category="TIRad LDAP Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=f"ldaps://{host}:636",
                    summary=f"Domain Controller '{host}' does not enforce LDAP Channel Binding (LdapEnforceChannelBinding < 2), leaving LDAPS vulnerable to NTLM relay (CWE-290).",
                    evidence={
                        "hostname": host,
                        "port": 636,
                        "expected_config": "LdapEnforceChannelBinding=2 (Always)",
                        "actual_config": "channel_binding_enforced=False",
                        "cwe": "CWE-290",
                        "cvss": 7.5,
                        "timestamp_utc": ts,
                    },
                    remediation="Set LdapEnforceChannelBinding=2 on all Domain Controllers after auditing Event IDs 3039–3041.",
                )
            )

        if rec.get("simple_bind_cleartext_allowed") is True or (rec.get("ldap_389_open") and rec.get("ldaps_636_open") is False):
            findings.append(
                Finding(
                    check_id="TIRAD-LDAP-004",
                    title="Cleartext LDAP Simple Bind Permitted or LDAPS Unavailable",
                    category="TIRad LDAP Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=f"ldap://{host}:389",
                    summary=f"Domain Controller '{host}' permits cleartext LDAP simple binds or lacks LDAPS (TCP/636) encryption (CWE-319).",
                    evidence={"hostname": host, "ldap_389_open": rec.get("ldap_389_open"), "ldaps_636_open": rec.get("ldaps_636_open"), "simple_bind_cleartext_allowed": rec.get("simple_bind_cleartext_allowed"), "cwe": "CWE-319", "cvss": 7.5, "timestamp_utc": ts},
                    remediation="Deploy valid DC certificates for LDAPS (636), migrate clients off cleartext simple binds (audit Event ID 2889), and require TLS.",
                )
            )

        if rec.get("ldaps_636_open") and rec.get("ldaps_cert_valid") is False:
            findings.append(
                Finding(
                    check_id="TIRAD-LDAP-005",
                    title="LDAPS Certificate Validation Failure",
                    category="TIRad LDAP Security",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=f"ldaps://{host}:636",
                    summary=f"LDAPS endpoint on '{host}:636' presented an untrusted, expired, or hostname-mismatched certificate (CWE-295).",
                    evidence={"hostname": host, "port": 636, "ldaps_cert_valid": False, "cwe": "CWE-295", "cvss": 5.3, "timestamp_utc": ts},
                    remediation="Issue a valid Domain Controller Authentication certificate from your enterprise PKI with matching DNS SANs.",
                )
            )

    return findings
