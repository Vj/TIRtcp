from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

EOL_OS_PATTERNS = (
    ("windows server 2008", "2020-01-14"),
    ("windows server 2012", "2023-10-10"),
    ("windows 7", "2020-01-14"),
    ("windows 8", "2023-01-10"),
    ("windows 10 1809", "2021-05-11"),
    ("centos 7", "2024-06-30"),
    ("ubuntu 18.04", "2023-05-31"),
)

# Minimum security baseline rules checking build/KB before confirming CVE (prevents backport false positives)
KNOWN_BASELINE_RULES: List[Dict[str, Any]] = [
    {
        "cve": "CVE-2020-1472",
        "name": "Netlogon Elevation of Privilege (Zerologon)",
        "product_match": "windows server 2016",
        "required_kbs": {"KB4571694", "KB4577015", "KB5001347"},
        "min_build": 14393.3866,
        "severity": Severity.CRITICAL,
        "cvss": 10.0,
    },
    {
        "cve": "CVE-2021-42287",
        "name": "Active Directory Domain Services Privilege Escalation (sAMAccountName Spoofing)",
        "product_match": "windows server 2019",
        "required_kbs": {"KB5007206", "KB5008218", "KB5012647"},
        "min_build": 17763.2300,
        "severity": Severity.HIGH,
        "cvss": 8.8,
    },
]


def _parse_build_float(build_str: str) -> float:
    parts = [p for p in str(build_str or "").split(".") if p.isdigit()]
    if not parts:
        return 0.0
    if len(parts) == 1:
        return float(parts[0])
    return float(f"{parts[0]}.{parts[1]}")


def audit_internal_patches_and_eol(host_inventories: List[Dict[str, Any]]) -> List[Finding]:
    """
    Build-aware & KB-aware vulnerability/patch and End-of-Life OS assessment.
    Per spec requirement: a version match without patch/KB evidence is NEVER reported as a confirmed
    FAIL — it is emitted as an OBSERVATION (needs patch verification) to avoid backport false positives.
    """
    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()

    for inv in host_inventories or []:
        host = str(inv.get("hostname") or inv.get("ip") or "unknown-host")
        os_name = str(inv.get("os_version") or "").strip()
        os_low = os_name.lower()
        build_num = _parse_build_float(str(inv.get("build_number") or ""))
        installed_kbs = {str(k).upper() for k in (inv.get("installed_kbs") or [])}
        patch_evidence_available = inv.get("installed_kbs") is not None or bool(inv.get("build_number"))

        # 1. End-of-Life OS Detection
        for eol_tok, eol_date in EOL_OS_PATTERNS:
            if eol_tok in os_low:
                findings.append(
                    Finding(
                        check_id="TIRNET-VULN-001",
                        title="End-of-Life Operating System Identified",
                        category="TIRnet Vulnerability & Patch",
                        status=FindingStatus.FAIL,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        affected_asset=host,
                        summary=f"Host '{host}' runs unsupported OS '{os_name}' (End-of-Life: {eol_date}), no longer receiving standard security patches (CWE-1104).",
                        evidence={"hostname": host, "os_version": os_name, "eol_date": eol_date, "cwe": "CWE-1104", "cvss": 7.5, "timestamp_utc": ts},
                        remediation="Upgrade or migrate workloads to a vendor-supported OS release (e.g., Windows Server 2022/2025) and isolate legacy systems.",
                    )
                )
                break

        # 2. Build- and KB-aware CVE correlation (respects backports & missing evidence)
        for rule in KNOWN_BASELINE_RULES:
            if rule["product_match"] not in os_low:
                continue
            kb_patched = bool(installed_kbs & rule["required_kbs"])
            build_patched = build_num >= rule["min_build"] if build_num > 0 else False
            if kb_patched or build_patched:
                findings.append(
                    Finding(
                        check_id="TIRNET-VULN-002",
                        title=f"Patch Verified for {rule['cve']} ({rule['name']})",
                        category="TIRnet Vulnerability & Patch",
                        status=FindingStatus.VERIFIED_PASS,
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        affected_asset=host,
                        summary=f"Host '{host}' meets patched build/KB baseline for {rule['cve']} (build={inv.get('build_number')}).",
                        evidence={"hostname": host, "cve": rule["cve"], "build_number": inv.get("build_number"), "timestamp_utc": ts},
                    )
                )
            elif patch_evidence_available:
                findings.append(
                    Finding(
                        check_id="TIRNET-VULN-002",
                        title=f"Missing Security Patch for {rule['cve']} ({rule['name']})",
                        category="TIRnet Vulnerability & Patch",
                        status=FindingStatus.FAIL,
                        severity=rule["severity"],
                        confidence=Confidence.HIGH,
                        affected_asset=host,
                        summary=(
                            f"Authenticated patch/build inventory for '{host}' ({os_name}, build {inv.get('build_number')}) "
                            f"shows required KBs ({', '.join(sorted(rule['required_kbs']))}) are absent."
                        ),
                        evidence={
                            "hostname": host,
                            "cve": rule["cve"],
                            "os_version": os_name,
                            "build_number": inv.get("build_number"),
                            "expected_min_build": rule["min_build"],
                            "required_kbs": sorted(rule["required_kbs"]),
                            "cvss": rule["cvss"],
                            "timestamp_utc": ts,
                        },
                        remediation=f"Apply the latest Windows Server cumulative security update addressing {rule['cve']} and reboot.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check_id="TIRNET-VULN-003",
                        title=f"Unverified Potential Exposure to {rule['cve']} (Missing Patch Inventory)",
                        category="TIRnet Vulnerability & Patch",
                        status=FindingStatus.OBSERVATION,
                        severity=Severity.LOW,
                        confidence=Confidence.LOW,
                        affected_asset=host,
                        summary=(
                            f"Banner/OS '{os_name}' on '{host}' matches product family for {rule['cve']}, but patch/KB "
                            "inventory was not collected; not marked as confirmed vulnerability to avoid backport false positives."
                        ),
                        evidence={"hostname": host, "cve": rule["cve"], "os_version": os_name, "missing_patch_evidence": True, "timestamp_utc": ts},
                        remediation="Run an authenticated patch inventory (Get-HotFix / WinRM) to verify exact OS build and installed KBs.",
                    )
                )

    return findings
