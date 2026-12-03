from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity


def audit_internal_service_posture(service_records: List[Dict[str, Any]]) -> List[Finding]:
    """
    Assess internal corporate infrastructure service configurations (P2 extended checklist):
      - DNS (zone transfer AXFR / open recursion)
      - RDP (Network Level Authentication NLA / weak encryption)
      - WinRM (unencrypted HTTP 5985 / Basic auth / AllowUnencrypted)
      - MSSQL (ForceEncryption disabled / mixed-mode SA enabled)
    """
    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()

    for rec in service_records or []:
        svc = str(rec.get("service", "")).lower()
        host = str(rec.get("hostname") or rec.get("host") or "unknown")
        port = rec.get("port")
        asset = f"{svc}://{host}:{port}" if port else f"{svc}://{host}"

        if svc == "rdp" and rec.get("nla_required") is False:
            findings.append(
                Finding(
                    check_id="TIRNET-SVC-001",
                    title="RDP Network Level Authentication (NLA) Not Enforced",
                    category="TIRnet Internal Services",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=asset,
                    summary=f"RDP service on {asset} does not require Network Level Authentication (NLA), exposing pre-auth RDP attack surface (CWE-306).",
                    evidence={"hostname": host, "port": port or 3389, "nla_required": False, "cwe": "CWE-306", "cvss": 7.5, "timestamp_utc": ts},
                    remediation="Enable 'Require user authentication for remote connections by using Network Level Authentication' and TLS encryption for RDP.",
                )
            )
        elif svc == "winrm" and (rec.get("http_enabled") is True or rec.get("allow_unencrypted") is True or rec.get("basic_auth") is True):
            findings.append(
                Finding(
                    check_id="TIRNET-SVC-002",
                    title="Insecure WinRM Transport or Authentication Configuration",
                    category="TIRnet Internal Services",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=asset,
                    summary=f"WinRM on {asset} permits unencrypted traffic or Basic auth (http={rec.get('http_enabled')}, allow_unencrypted={rec.get('allow_unencrypted')}, basic_auth={rec.get('basic_auth')}) (CWE-319).",
                    evidence={"hostname": host, "port": port or 5985, **rec, "cwe": "CWE-319", "cvss": 6.5, "timestamp_utc": ts},
                    remediation="Configure WinRM over HTTPS (5986), set AllowUnencrypted=false, disable Basic authentication, and restrict TrustedHosts.",
                )
            )
        elif svc == "dns" and (rec.get("zone_transfer_allowed") is True or rec.get("open_recursion") is True):
            findings.append(
                Finding(
                    check_id="TIRNET-SVC-003",
                    title="Internal DNS Misconfiguration (Zone Transfer / Open Recursion)",
                    category="TIRnet Internal Services",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=asset,
                    summary=f"DNS server {asset} permits unrestricted zone transfers (AXFR={rec.get('zone_transfer_allowed')}) or open recursion (CWE-200).",
                    evidence={"hostname": host, "port": port or 53, **rec, "cwe": "CWE-200", "cvss": 5.3, "timestamp_utc": ts},
                    remediation="Restrict DNS zone transfers (AXFR) strictly to authorized secondary name servers and scope recursion to trusted internal subnets.",
                )
            )
        elif svc == "mssql" and (rec.get("force_encryption") is False or rec.get("sa_enabled") is True):
            findings.append(
                Finding(
                    check_id="TIRNET-SVC-004",
                    title="MSSQL Insecure Authentication or Unencrypted Transport Posture",
                    category="TIRnet Internal Services",
                    status=FindingStatus.FAIL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=asset,
                    summary=f"MSSQL instance {asset} has ForceEncryption={rec.get('force_encryption')} / sa_enabled={rec.get('sa_enabled')} (CWE-319/CWE-287).",
                    evidence={"hostname": host, "port": port or 1433, **rec, "cwe": "CWE-319", "cvss": 6.5, "timestamp_utc": ts},
                    remediation="Enable ForceEncryption with a valid internal CA certificate, prefer Windows Authentication mode, and disable/rename the built-in SA account.",
                )
            )

    return findings
