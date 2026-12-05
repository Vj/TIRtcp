from __future__ import annotations

"""
TIRtcp Threat Intelligence Integration Engine (M40 - v4.4.0)
Offline-first correlation of findings against local/cached threat intelligence feeds:
  - CISA KEV / EPSS / Active Ransomware CVE enrichment
  - Malicious / C2 IP & Domain IOC matching
  - MITRE ATT&CK technique & threat-actor correlation
Automatically feeds M24 Advanced Risk Scoring exploitability factors.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Finding

DEFAULT_THREAT_INTEL_PATH = Path("config/threat_intel_sample.json")


def load_threat_intel_feed(feed_path: Optional[Path] = None) -> Dict[str, Any]:
    p = Path(feed_path) if feed_path else DEFAULT_THREAT_INTEL_PATH
    if not p.exists():
        return {"cves": {}, "iocs": {}, "check_mappings": {}}
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
        if isinstance(data, dict):
            return {
                "feed_version": data.get("feed_version", "1.0"),
                "cves": data.get("cves") or {},
                "iocs": data.get("iocs") or {},
                "check_mappings": data.get("check_mappings") or {},
            }
    except (OSError, ValueError):
        pass
    return {"cves": {}, "iocs": {}, "check_mappings": {}}


def enrich_findings_with_threat_intel(
    findings: List[Finding],
    feed_path: Optional[Path] = None,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """Correlate findings with CVE/KEV, IOC, and ATT&CK threat intelligence."""
    feed = load_threat_intel_feed(feed_path)
    cves = {str(k).upper(): v for k, v in (feed.get("cves") or {}).items()}
    iocs = {str(k).lower(): v for k, v in (feed.get("iocs") or {}).items()}
    chk_map = {str(k).upper(): v for k, v in (feed.get("check_mappings") or {}).items()}

    enriched_count = 0
    kev_hits = 0
    ioc_hits = 0

    for f in findings or []:
        if not isinstance(f.evidence, dict):
            f.evidence = {}
        matched_cves: List[Dict[str, Any]] = []
        matched_iocs: List[Dict[str, Any]] = []

        # Match CVE identifiers in evidence or summary
        cand_cves = set()
        if f.evidence.get("cve"):
            cand_cves.add(str(f.evidence["cve"]).upper())
        for c in f.evidence.get("cves") or []:
            cand_cves.add(str(c).upper())

        for cve_id in sorted(cand_cves):
            if cve_id in cves:
                meta = cves[cve_id]
                matched_cves.append({"cve": cve_id, **meta})
                if meta.get("in_cisa_kev"):
                    f.evidence["in_cisa_kev"] = True
                    kev_hits += 1
                if meta.get("epss_score") is not None:
                    f.evidence["epss_score"] = max(float(f.evidence.get("epss_score") or 0.0), float(meta["epss_score"]))
                if meta.get("exploit_available"):
                    f.evidence["exploit_available"] = True

        # Match IOCs against affected_asset and evidence indicators
        haystack = f"{f.affected_asset} {json.dumps(f.evidence, default=str)}".lower()
        for ioc_val, ioc_meta in iocs.items():
            if ioc_val and ioc_val in haystack:
                matched_iocs.append({"indicator": ioc_val, **ioc_meta})
                f.evidence["exploit_available"] = True
                ioc_hits += 1

        # Match check_id ATT&CK / threat campaign context
        chk_intel = chk_map.get(str(f.check_id).upper())
        if matched_cves or matched_iocs or chk_intel:
            enriched_count += 1
            f.evidence["threat_intel"] = {
                "matched_cves": matched_cves,
                "matched_iocs": matched_iocs,
                "attack_context": chk_intel or {},
            }

    return findings, {
        "feed_version": feed.get("feed_version", "1.0"),
        "findings_enriched": enriched_count,
        "kev_matches": kev_hits,
        "ioc_matches": ioc_hits,
    }
