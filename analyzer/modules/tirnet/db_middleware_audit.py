from __future__ import annotations

"""
TIRnet Database & Middleware Security Assessment (M33 - v4.3.0)
Read-only configuration & posture auditing across enterprise databases and middleware:
  - MSSQL, PostgreSQL, MySQL/MariaDB, Oracle: TLS transport, xp_cmdshell/CLR, trust auth, remote superuser
  - Cache & Brokers (Redis, RabbitMQ, Kafka): unauthenticated access, missing TLS/SASL
  - Database audit logging & Transparent Data Encryption (TDE)
  - Middleware (IIS, Tomcat, Nginx, JMX): exposed admin consoles, WebDAV, directory listing, TLS
"""

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

BROKER_ENGINES = {"redis", "rabbitmq", "kafka", "memcached"}
MIDDLEWARE_ENGINES = {"iis", "tomcat", "nginx", "apache", "jmx", "weblogic", "jboss"}


def audit_database_and_middleware(records: List[Dict[str, Any]]) -> List[Finding]:
    """Audit enterprise databases, message brokers, caches, and application middleware posture."""
    findings: List[Finding] = []
    if not records:
        return findings

    ts = datetime.now(timezone.utc).isoformat()
    for rec in records:
        if not isinstance(rec, dict):
            continue
        engine = str(rec.get("engine") or rec.get("service") or "database").strip().lower()
        host = str(rec.get("hostname") or rec.get("host") or rec.get("ip") or "unknown")
        port = rec.get("port")
        asset = f"{engine}://{host}:{port}" if port else f"{engine}://{host}"
        issues = 0

        if engine in MIDDLEWARE_ENGINES:
            mw_gaps: List[str] = []
            if rec.get("admin_console_exposed") is True or rec.get("jmx_unauthenticated") is True:
                mw_gaps.append("Unauthenticated admin/JMX console exposed")
            if rec.get("webdav_enabled") is True:
                mw_gaps.append("WebDAV enabled")
            if rec.get("directory_listing_enabled") is True:
                mw_gaps.append("Directory listing enabled")
            if rec.get("tls_required") is False:
                mw_gaps.append("HTTPS/TLS not enforced")
            if rec.get("version_banner_exposed") is True:
                mw_gaps.append("Server version banner disclosed")
            if mw_gaps:
                issues += 1
                findings.append(
                    Finding(
                        check_id="TIRNET-MW-001",
                        title=f"Insecure {engine.upper()} Middleware Exposure or Hardening Gap",
                        category="TIRnet Database & Middleware",
                        status=FindingStatus.FAIL,
                        severity=Severity.HIGH if (rec.get("admin_console_exposed") or rec.get("jmx_unauthenticated")) else Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_asset=asset,
                        summary=f"Middleware '{asset}' exhibits configuration weaknesses: {'; '.join(mw_gaps)} (CWE-284/CWE-319).",
                        evidence={"engine": engine, "hostname": host, "gaps": mw_gaps, "detection_methods": ["middleware_posture_audit"], "cwe": "CWE-284", "cvss": 8.0 if rec.get("admin_console_exposed") else 5.8, "timestamp_utc": ts},
                        remediation="Restrict or disable exposed admin/JMX consoles, disable WebDAV and directory browsing, enforce TLS 1.2+, and suppress version headers.",
                    )
                )
        elif engine in BROKER_ENGINES:
            brk_gaps: List[str] = []
            if rec.get("auth_required") is False or rec.get("requirepass_set") is False or rec.get("default_guest_remote") is True:
                brk_gaps.append("Unauthenticated or default-credential access permitted")
            if rec.get("tls_required") is False or rec.get("sasl_enabled") is False:
                brk_gaps.append("Transport encryption (TLS) or SASL disabled")
            if brk_gaps:
                issues += 1
                findings.append(
                    Finding(
                        check_id="TIRNET-DB-002",
                        title=f"Unauthenticated or Unencrypted {engine.upper()} Cache/Broker Service",
                        category="TIRnet Database & Middleware",
                        status=FindingStatus.FAIL,
                        severity=Severity.CRITICAL if rec.get("auth_required") is False or rec.get("requirepass_set") is False else Severity.HIGH,
                        confidence=Confidence.HIGH,
                        affected_asset=asset,
                        summary=f"Broker/cache '{asset}' allows unauthenticated or cleartext access: {'; '.join(brk_gaps)} (CWE-306).",
                        evidence={"engine": engine, "hostname": host, "gaps": brk_gaps, "detection_methods": ["broker_posture_audit"], "cwe": "CWE-306", "cvss": 9.1 if rec.get("auth_required") is False else 7.5, "timestamp_utc": ts},
                        remediation=f"Require strong authentication/ACLs and TLS on {engine.upper()}, disable guest remote logins, and bind to isolated backend subnets.",
                    )
                )
        else:
            # Relational / NoSQL DB checks
            db_gaps: List[str] = []
            if rec.get("tls_required") is False:
                db_gaps.append("TLS transport encryption not enforced")
            if rec.get("xp_cmdshell_enabled") is True or rec.get("clr_enabled") is True:
                db_gaps.append("Dangerous OS execution feature enabled (xp_cmdshell / CLR)")
            if rec.get("trust_auth_enabled") is True or rec.get("default_or_empty_password") is True:
                db_gaps.append("Passwordless trust auth or default/empty credentials")
            if rec.get("remote_superuser_enabled") is True:
                db_gaps.append("Remote superuser/SA login enabled")
            if db_gaps:
                issues += 1
                findings.append(
                    Finding(
                        check_id="TIRNET-DB-001",
                        title=f"{engine.upper()} Database Weak Authentication, OS Execution, or Cleartext Transport",
                        category="TIRnet Database & Middleware",
                        status=FindingStatus.FAIL,
                        severity=Severity.CRITICAL if (rec.get("trust_auth_enabled") or rec.get("default_or_empty_password") or rec.get("xp_cmdshell_enabled")) else Severity.HIGH,
                        confidence=Confidence.HIGH,
                        affected_asset=asset,
                        summary=f"Database '{asset}' exhibits critical security gaps: {'; '.join(db_gaps)} (CWE-287/CWE-319).",
                        evidence={"engine": engine, "hostname": host, "gaps": db_gaps, "detection_methods": ["database_posture_audit"], "cwe": "CWE-287", "cvss": 9.0 if (rec.get("xp_cmdshell_enabled") or rec.get("default_or_empty_password")) else 7.5, "timestamp_utc": ts},
                        remediation="Enforce TLS 1.2+, disable xp_cmdshell/CLR and trust authentication, remove default credentials, and restrict remote superuser logins.",
                    )
                )

            if rec.get("audit_logging_enabled") is False or rec.get("tde_enabled") is False:
                issues += 1
                findings.append(
                    Finding(
                        check_id="TIRNET-DB-003",
                        title=f"{engine.upper()} Database Audit Logging or TDE Encryption Gap",
                        category="TIRnet Database & Middleware",
                        status=FindingStatus.FAIL,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_asset=asset,
                        summary=f"Database '{asset}' lacks comprehensive audit logging ({rec.get('audit_logging_enabled')}) or Transparent Data Encryption ({rec.get('tde_enabled')}) (CWE-311/CWE-778).",
                        evidence={"engine": engine, "hostname": host, "audit_logging_enabled": rec.get("audit_logging_enabled"), "tde_enabled": rec.get("tde_enabled"), "detection_methods": ["database_posture_audit"], "cwe": "CWE-311", "cvss": 5.5, "timestamp_utc": ts},
                        remediation="Enable database audit logging forwarded to SIEM and enable Transparent Data Encryption (TDE) for data-at-rest protection.",
                    )
                )

        if issues == 0:
            findings.append(
                Finding(
                    check_id="TIRNET-DB-001",
                    title=f"{engine.upper()} Security Baseline Compliant",
                    category="TIRnet Database & Middleware",
                    status=FindingStatus.VERIFIED_PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_asset=asset,
                    summary=f"Audited {engine.upper()} instance '{asset}'; authentication, TLS, logging, and hardening baselines passed.",
                    evidence={"engine": engine, "hostname": host, "detection_methods": ["database_posture_audit"], "timestamp_utc": ts},
                )
            )

    return findings
