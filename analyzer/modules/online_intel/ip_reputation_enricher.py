from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

DEFAULT_CACHE_PATH = Path("config/ip_reputation_cache.json")


def _is_private_or_reserved(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
    except ValueError:
        return False


def _load_offline_cache(path: Path = DEFAULT_CACHE_PATH) -> Dict[str, Dict[str, Any]]:
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {}


def lookup_ip_reputation_online(ip: str, api_key: Optional[str] = None, timeout: float = 4.0) -> Optional[Dict[str, Any]]:
    if not api_key:
        return None
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
    req = urllib.request.Request(url, headers={"Key": api_key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            d = json.loads(resp.read().decode("utf-8")).get("data", {})
            return {
                "ip": ip,
                "abuse_confidence_score": d.get("abuseConfidenceScore", 0),
                "total_reports": d.get("totalReports", 0),
                "country_code": d.get("countryCode"),
                "is_tor": d.get("isTor", False),
                "source": "abuseipdb_online",
            }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def enrich_destination_ips(
    observed_ips: List[str],
    allow_online: bool = False,
    api_key: Optional[str] = None,
    cache_path: Path = DEFAULT_CACHE_PATH,
) -> List[Finding]:
    findings: List[Finding] = []
    cache = _load_offline_cache(cache_path)
    public_ips = [ip for ip in dict.fromkeys(observed_ips) if not _is_private_or_reserved(ip)]
    skipped_private = [ip for ip in dict.fromkeys(observed_ips) if _is_private_or_reserved(ip)]
    flagged: List[Dict[str, Any]] = []
    unresolved: List[str] = []

    for ip in public_ips:
        rep = cache.get(ip)
        if rep is None and allow_online:
            rep = lookup_ip_reputation_online(ip, api_key=api_key)
        if rep is None:
            unresolved.append(ip)
            continue
        if int(rep.get("abuse_confidence_score", 0)) >= 50:
            flagged.append({**rep, "ip": ip})

    if flagged:
        findings.append(
            Finding(
                check_id="TCP-NET-011",
                title="Outbound Connection(s) to IP(s) with Elevated Abuse Reputation",
                category="Network & Protocol",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_asset="Observed network destinations",
                summary=f"{len(flagged)} destination IP(s) have an abuse confidence score >= 50.",
                evidence={"flagged_destinations": flagged[:10]},
                remediation="Manually verify destination purpose before escalation.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="TCP-NET-011",
                title="No Outbound Connections to Known-Poor-Reputation IPs",
                category="Network & Protocol",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_asset="Observed network destinations",
                summary=f"{len(public_ips)} public destination IP(s) checked; none exceeded threshold.",
                evidence={"public_ips_checked": len(public_ips), "unresolved": unresolved[:15], "skipped_private": skipped_private[:15]},
            )
        )
    return findings
