"""
TIRtcp Vulnerability Governance & CVE Applicability Engine (v3.5.0)
  1. Validates CVE applicability (ensuring a version match is only marked confirmed when
     supported by binary presence, DLL import/load telemetry, or reachable symbol evidence).
  2. Computes composite priority score combining CVSS v3.1/v4.0, EPSS probability, and CISA KEV status.
  3. Applies risk-acceptance / false-positive exceptions and assigns remediation SLA windows.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

SLA_DAYS_BY_SEVERITY = {
    "Critical": 7,
    "High": 30,
    "Medium": 90,
    "Low": 180,
    "Info": 365,
}

COMPONENT_ALIASES: Dict[str, List[str]] = {
    "openssl": ["openssl", "libssl", "libcrypto", "ssleay"],
    "curl": ["curl", "libcurl"],
    "sqlite": ["sqlite", "sqlite3"],
    "zlib": ["zlib", "zlib1"],
    "log4j": ["log4j"],
}


def validate_cve_applicability(
    component_name: str,
    loaded_modules: List[str],
    imported_symbols: List[str],
    binary_files: List[str],
) -> Dict[str, Any]:
    """
    Determine whether a vulnerable package/library is actively loaded or linked in the target,
    preventing unverified version-only false positives.
    """
    comp_low = (component_name or "").strip().lower()
    aliases = COMPONENT_ALIASES.get(comp_low, [comp_low])

    def _matches(val: str) -> bool:
        low = val.lower()
        return any(a and a in low for a in aliases)

    in_binaries = [b for b in binary_files if _matches(b)]
    in_loaded = [m for m in loaded_modules if _matches(m)]
    in_symbols = [s for s in imported_symbols if _matches(s)]

    confirmed = bool(in_loaded or in_symbols or in_binaries)
    return {
        "component": component_name,
        "aliases_checked": aliases,
        "applicability_status": "CONFIRMED_APPLICABLE" if confirmed else "UNCONFIRMED_VERSION_MATCH",
        "supporting_evidence": {
            "matched_binaries": in_binaries[:5],
            "runtime_loaded_modules": in_loaded[:5],
            "imported_symbols": in_symbols[:5],
        },
    }


def compute_priority_and_sla(
    severity: str,
    cvss_score: float = 5.0,
    epss_score: float = 0.0,
    in_cisa_kev: bool = False,
    exceptions: Optional[List[Dict[str, Any]]] = None,
    check_id: str = "",
) -> Dict[str, Any]:
    """Calculate composite risk priority (CVSS + EPSS + KEV), SLA due date, and exception waiver state."""
    sev = severity.capitalize() if severity else "Medium"
    sla_days = SLA_DAYS_BY_SEVERITY.get(sev, 90)
    due_date = (datetime.now(timezone.utc) + timedelta(days=sla_days)).strftime("%Y-%m-%d")

    priority_score = round(min(100.0, (cvss_score * 7.0) + (epss_score * 20.0) + (25.0 if in_cisa_kev else 0.0)), 1)

    waived = False
    waiver_reason = None
    for exc in exceptions or []:
        if exc.get("check_id") == check_id and exc.get("status") in ("accepted_risk", "false_positive"):
            waived = True
            waiver_reason = exc.get("reason", "Approved exception")
            break

    return {
        "priority_score": priority_score,
        "in_cisa_kev": in_cisa_kev,
        "epss_score": epss_score,
        "sla_days": sla_days,
        "sla_due_utc": due_date,
        "governance_status": "WAIVED_OR_FALSE_POSITIVE" if waived else "OPEN",
        "waiver_reason": waiver_reason,
    }
