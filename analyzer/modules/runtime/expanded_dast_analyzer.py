"""
TIRtcp Expanded Dynamic Application Security Testing (DAST) Module (Phase 2 - Domain 3)
Analyzes Procmon CSV / runtime event logs for:
  - Suspicious child-process execution (cmd.exe, powershell.exe, rundll32.exe, mshta.exe)
  - Sensitive registry persistence/policy modifications (RegSetValue on Run/Services/Policies)
  - Application crashes & access violations (WerFault.exe, 0xC0000005)
Produces zero false positives when runtime telemetry is absent.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.dev_remediation import build_developer_remediation_card
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

LOLBINS = ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe")
SENSITIVE_REG_SUBKEYS = ("\\currentversion\\run", "\\currentcontrolset\\services\\", "\\policies\\system", "\\winlogon")


def audit_expanded_dast_telemetry(
    target_path: Path,
    mapper: ComplianceMapper,
    procmon_csv: Optional[Path] = None,
) -> List[Finding]:
    if procmon_csv is None or not procmon_csv.exists() or not procmon_csv.is_file():
        return []

    refs = mapper.resolve("TCP-HOST-001")
    child_procs: List[Dict[str, str]] = []
    reg_writes: List[Dict[str, str]] = []
    crashes: List[Dict[str, str]] = []

    try:
        with procmon_csv.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                op = str(row.get("Operation") or "").strip()
                path_val = str(row.get("Path") or "").strip()
                proc_name = str(row.get("Process Name") or "").strip()
                detail = str(row.get("Detail") or "").strip()
                low_path = path_val.lower()

                if op.lower() in ("process create", "process start") and any(lb in low_path for lb in LOLBINS):
                    child_procs.append({"parent": proc_name, "child_path": path_val, "detail": detail[:120]})
                elif op.lower() in ("regsetvalue", "regcreatekey") and any(sk in low_path for sk in SENSITIVE_REG_SUBKEYS):
                    reg_writes.append({"process": proc_name, "registry_path": path_val, "detail": detail[:120]})
                elif "werfault.exe" in proc_name.lower() or "0xc0000005" in detail.lower():
                    crashes.append({"process": proc_name, "operation": op, "detail": detail[:120]})
    except OSError:
        return []

    findings: List[Finding] = []
    if child_procs:
        findings.append(
            Finding(
                check_id="TCP-DAST-001",
                title=f"Runtime Child-Process Execution of Windows LOLBins ({len(child_procs)} event(s))",
                category="Dynamic Application Security Testing (DAST)",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="Target application spawned command shells or script interpreters at runtime.",
                evidence={
                    "child_process_events": child_procs[:20],
                    "developer_remediation": build_developer_remediation_card("TCP-DAST-PROC-001", child_procs[0]["child_path"]),
                },
                remediation="Avoid invoking cmd.exe or powershell.exe via shell execution; use direct Win32/native APIs with strict argument arrays.",
                compliance_support=refs,
            )
        )

    if reg_writes:
        findings.append(
            Finding(
                check_id="TCP-DAST-002",
                title=f"Runtime Modification of Sensitive Windows Registry Keys ({len(reg_writes)} event(s))",
                category="Dynamic Application Security Testing (DAST)",
                status=FindingStatus.OBSERVATION,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="Application modified startup, service, or policy registry keys during execution.",
                evidence={"registry_events": reg_writes[:20]},
                remediation="Verify registry writes are authorized and protected by administrative ACLs.",
                compliance_support=refs,
            )
        )

    if crashes:
        findings.append(
            Finding(
                check_id="TCP-DAST-003",
                title=f"Runtime Application Crash / Access Violation Observed ({len(crashes)} event(s))",
                category="Dynamic Application Security Testing (DAST)",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=str(target_path),
                summary="Memory access violation or Windows Error Reporting crash occurred during dynamic execution.",
                evidence={"crash_events": crashes[:10]},
                remediation="Investigate crash dump with WinDbg/AddressSanitizer to eliminate memory corruption vulnerabilities.",
                compliance_support=refs,
            )
        )

    return findings
