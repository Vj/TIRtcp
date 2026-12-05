from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer import __version__
from analyzer.core.schema import Finding

CEF_SEVERITY_MAP = {
    "critical": 10,
    "high": 8,
    "medium": 5,
    "low": 3,
    "info": 1,
}

SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

SECRET_SCRUB_RE = re.compile(
    r"(?i)(password|passwd|pwd|cpassword|ntlm_hash|bearer|token|secret)\s*[:=]\s*[^\s,;\"']+"
)


def _scrub(text: Any) -> str:
    return SECRET_SCRUB_RE.sub(r"\1=[REDACTED]", str(text or ""))


def _cef_escape_header(val: str) -> str:
    return _scrub(val).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_escape_ext(val: str) -> str:
    return (
        _scrub(val)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _normalize_finding(item: Any) -> Dict[str, Any]:
    if isinstance(item, dict):
        return {
            "check_id": str(item.get("check_id") or item.get("finding_id") or "TIR-000"),
            "title": str(item.get("title") or item.get("finding_title") or "Security Finding"),
            "category": str(item.get("category") or item.get("affected_service") or "TIRnet/TIRad"),
            "status": str(item.get("status") or "Observation"),
            "severity": str(item.get("severity") or "Info"),
            "affected_asset": str(item.get("affected_asset") or item.get("asset_details") or "internal"),
            "summary": str(item.get("summary") or item.get("observation") or ""),
            "remediation": str(item.get("remediation") or item.get("recommendation") or ""),
            "evidence": item.get("evidence") if isinstance(item.get("evidence"), dict) else {},
        }
    return {
        "check_id": str(item.check_id),
        "title": str(item.title),
        "category": str(item.category),
        "status": str(getattr(item.status, "value", item.status)),
        "severity": str(getattr(item.severity, "value", item.severity)),
        "affected_asset": str(item.affected_asset),
        "summary": str(item.summary),
        "remediation": str(item.remediation or ""),
        "evidence": item.evidence if isinstance(item.evidence, dict) else {},
    }


def findings_to_cef_lines(
    findings: List[Any],
    engagement_id: str = "TIRNET-ENG",
    product_version: str = __version__,
) -> List[str]:
    """Convert TIRnet/TIRad findings into ArcSight/Splunk/Sentinel-compatible CEF v0 events."""
    lines: List[str] = []
    for raw in findings or []:
        f = _normalize_finding(raw)
        sev_low = f["severity"].strip().lower()
        cef_sev = CEF_SEVERITY_MAP.get(sev_low, 1)
        sig_id = _cef_escape_header(f["check_id"])
        name = _cef_escape_header(f["title"])
        ext_parts = [
            f"dhost={_cef_escape_ext(f['affected_asset'])}",
            f"cat={_cef_escape_ext(f['category'])}",
            f"outcome={_cef_escape_ext(f['status'])}",
            f"cs1Label=EngagementID cs1={_cef_escape_ext(engagement_id)}",
            f"cs2Label=SeverityLabel cs2={_cef_escape_ext(f['severity'])}",
            f"msg={_cef_escape_ext(f['summary'][:320])}",
        ]
        ev = f.get("evidence") or {}
        if ev.get("cwe"):
            ext_parts.append(f"cs3Label=CWE cs3={_cef_escape_ext(str(ev['cwe']))}")
        if ev.get("cvss") is not None:
            ext_parts.append(f"cfp1Label=CVSS cfp1={_cef_escape_ext(str(ev['cvss']))}")
        lines.append(
            f"CEF:0|StaarkenInfoSec|TIRtcp-TIRnet|{product_version}|{sig_id}|{name}|{cef_sev}|{' '.join(ext_parts)}"
        )
    return lines


def export_cef_file(
    findings: List[Any],
    out_path: Path,
    engagement_id: str = "TIRNET-ENG",
) -> Path:
    lines = findings_to_cef_lines(findings, engagement_id=engagement_id)
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return p


def findings_to_sarif_dict(
    findings: List[Any],
    engagement_id: str = "TIRNET-ENG",
    tool_version: str = __version__,
) -> Dict[str, Any]:
    """Build a SARIF v2.1.0 report for CI/CD security gates (GitHub, Azure DevOps, DefectDojo)."""
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for raw in findings or []:
        f = _normalize_finding(raw)
        cid = f["check_id"]
        sev_low = f["severity"].strip().lower()
        status_low = f["status"].strip().lower()
        ev = f.get("evidence") or {}

        if cid not in rules_by_id:
            rules_by_id[cid] = {
                "id": cid,
                "name": re.sub(r"[^A-Za-z0-9_]", "", cid),
                "shortDescription": {"text": _scrub(f["title"])},
                "help": {"text": _scrub(f["remediation"] or "Apply CIS/Microsoft security baseline.")},
                "properties": {
                    "category": f["category"],
                    "cwe": ev.get("cwe", ""),
                    "compliance_frameworks": ev.get("compliance_frameworks", {}),
                },
            }

        if status_low != "fail":
            continue

        results.append({
            "ruleId": cid,
            "level": SARIF_LEVEL_MAP.get(sev_low, "warning"),
            "message": {"text": _scrub(f["summary"])},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": _scrub(f["affected_asset"]).replace("\\", "/"),
                        }
                    }
                }
            ],
            "properties": {
                "engagement_id": engagement_id,
                "severity": f["severity"],
                "status": f["status"],
                "cvss": ev.get("cvss"),
                "cwe": ev.get("cwe"),
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TIRtcp-TIRnet-TIRad",
                        "version": tool_version,
                        "informationUri": "https://staarken.local/tirtcp",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "automationDetails": {"id": f"{engagement_id}/tirnet-tirad"},
                "results": results,
            }
        ],
    }


def export_sarif_file(
    findings: List[Any],
    out_path: Path,
    engagement_id: str = "TIRNET-ENG",
) -> Path:
    sarif = findings_to_sarif_dict(findings, engagement_id=engagement_id)
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return p


def build_webhook_alert_payload(
    engagement_id: str,
    score_info: Dict[str, Any],
    findings: List[Any],
    min_severity: str = "high",
) -> Dict[str, Any]:
    """Build a sanitized SOAR/Slack/Teams-friendly JSON alert payload filtered by min_severity."""
    threshold = SEV_RANK.get(min_severity.strip().lower(), 3)
    matched: List[Dict[str, str]] = []
    for raw in findings or []:
        f = _normalize_finding(raw)
        if f["status"].strip().lower() != "fail":
            continue
        if SEV_RANK.get(f["severity"].strip().lower(), 0) >= threshold:
            matched.append({
                "check_id": f["check_id"],
                "severity": f["severity"],
                "title": _scrub(f["title"]),
                "affected_asset": _scrub(f["affected_asset"]),
                "summary": _scrub(f["summary"])[:220],
            })

    return {
        "source": "TIRtcp-TIRnet-TIRad",
        "engagement_id": engagement_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "score": score_info.get("score"),
        "rating": score_info.get("rating"),
        "min_severity_filter": min_severity,
        "alert_count": len(matched),
        "alerts": matched[:25],
    }


def dispatch_webhook_alert(
    webhook_url: str,
    engagement_id: str,
    score_info: Dict[str, Any],
    findings: List[Any],
    min_severity: str = "high",
    timeout: float = 10.0,
) -> Tuple[bool, str, Dict[str, Any]]:
    """Send threshold-gated JSON alert to an authorized HTTP/HTTPS webhook endpoint."""
    payload = build_webhook_alert_payload(engagement_id, score_info, findings, min_severity=min_severity)
    parsed = urllib.parse.urlparse(webhook_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, f"Invalid webhook URL: {webhook_url}", payload
    if payload["alert_count"] == 0:
        return True, f"No findings met min_severity='{min_severity}'; webhook dispatch skipped.", payload

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url.strip(),
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": f"TIRtcp-SIEM/{__version__}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = getattr(resp, "status", 200)
            return 200 <= int(code) < 300, f"Webhook delivered (HTTP {code}, {payload['alert_count']} alerts)", payload
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, f"Webhook delivery failed ({type(exc).__name__}: {exc})", payload


def findings_to_leef_lines(
    findings: List[Any],
    engagement_id: str = "TIRNET-ENG",
    product_version: str = __version__,
) -> List[str]:
    """Convert findings into IBM QRadar LEEF v2.0 events with secret scrubbing."""
    lines: List[str] = []
    for raw in findings or []:
        f = _normalize_finding(raw)
        sev_num = CEF_SEVERITY_MAP.get(f["severity"].strip().lower(), 1)
        sig_id = _cef_escape_header(f["check_id"])
        attrs = "\t".join([
            f"sev={sev_num}",
            f"cat={_scrub(f['category']).replace('\t', ' ')}",
            f"dst={_scrub(f['affected_asset']).replace('\t', ' ')}",
            f"status={_scrub(f['status']).replace('\t', ' ')}",
            f"engagementId={_scrub(engagement_id).replace('\t', ' ')}",
            f"msg={_scrub(f['title']).replace('\t', ' ')}",
        ])
        lines.append(f"LEEF:2.0|StaarkenInfoSec|TIRtcp|{product_version}|{sig_id}|^|{attrs}")
    return lines


def export_leef_file(
    findings: List[Any],
    out_path: Path,
    engagement_id: str = "TIRNET-ENG",
) -> Path:
    lines = findings_to_leef_lines(findings, engagement_id=engagement_id)
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return p


def findings_to_ocsf_events(
    findings: List[Any],
    engagement_id: str = "TIRNET-ENG",
    client_id: str = "default",
) -> List[Dict[str, Any]]:
    """Convert findings into OCSF Detection Finding (class_uid=2004) structured JSON events."""
    ocsf_sev_id = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    ts = datetime.now(timezone.utc).isoformat()
    events: List[Dict[str, Any]] = []
    for raw in findings or []:
        f = _normalize_finding(raw)
        sev_low = f["severity"].strip().lower()
        events.append({
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "time": ts,
            "severity_id": ocsf_sev_id.get(sev_low, 1),
            "severity": f["severity"],
            "status": f["status"],
            "metadata": {"product": {"name": "TIRtcp", "vendor_name": "StaarkenInfoSec", "version": __version__}},
            "finding_info": {
                "uid": f["check_id"],
                "title": _scrub(f["title"]),
                "desc": _scrub(f["summary"]),
            },
            "resources": [{"uid": _scrub(f["affected_asset"]), "type": f["category"]}],
            "unmapped": {"engagement_id": engagement_id, "client_id": client_id},
        })
    return events


def export_ocsf_file(
    findings: List[Any],
    out_path: Path,
    engagement_id: str = "TIRNET-ENG",
    client_id: str = "default",
) -> Path:
    events = findings_to_ocsf_events(findings, engagement_id=engagement_id, client_id=client_id)
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"events": events}, indent=2), encoding="utf-8")
    return p

