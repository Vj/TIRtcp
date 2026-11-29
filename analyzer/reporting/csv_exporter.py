"""
TIRtcp CSV Report Exporter (analyzer/reporting/csv_exporter.py)
Exports assessment findings into flat spreadsheet-ready CSV format including
offline/online execution classification, CWE/CVE references, and remediation guidance.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict, List


OFFLINE_CAPABLE_PREFIXES = (
    "TCP-BIN-",
    "TCP-SIG-",
    "TCP-STR-",
    "TCP-NET-",
    "TCP-IPC-",
    "TCP-DLL-",
    "TCP-STOR-",
    "TCP-ELEC-",
    "TCP-MEM-",
    "TCP-PROV-",
    "TCP-MCP-",
    "TCP-AI-",
)


def is_check_offline_supported(check_id: str) -> bool:
    cid = (check_id or "").upper()
    return any(cid.startswith(p) for p in OFFLINE_CAPABLE_PREFIXES)


def export_findings_csv(findings: List[Dict[str, Any]], out_csv: Path, operating_mode: str = "offline") -> Path:
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "check_id",
        "title",
        "category",
        "status",
        "severity",
        "confidence",
        "operating_mode",
        "offline_supported",
        "affected_asset",
        "summary",
        "remediation",
        "compliance_refs",
    ]
    with out_csv.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for f in findings:
            cid = str(f.get("check_id", ""))
            crefs = "; ".join(
                f"{c.get('framework')}:{c.get('control_id')}"
                for c in (f.get("compliance_support") or [])
                if isinstance(c, dict)
            )
            writer.writerow({
                "check_id": cid,
                "title": f.get("title", ""),
                "category": f.get("category", ""),
                "status": f.get("status", ""),
                "severity": f.get("severity", ""),
                "confidence": f.get("confidence", ""),
                "operating_mode": operating_mode,
                "offline_supported": "Yes" if is_check_offline_supported(cid) else "Online-Optional",
                "affected_asset": f.get("affected_asset", ""),
                "summary": f.get("summary", ""),
                "remediation": f.get("remediation", ""),
                "compliance_refs": crefs,
            })
    return out_csv
