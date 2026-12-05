"""
TIRtcp Online & Offline-Cached Vulnerability Intelligence Enricher
Supports:
  - Operating Mode detection ('online', 'offline', 'auto') with strict zero-network guarantee in 'offline' mode
  - Multi-hash calculation (SHA-256, SHA-512, MD5) for binary provenance
  - Online OSV (api.osv.dev) & NVD CVE v2.0 (services.nvd.nist.gov) enrichment with local JSON caching
    so subsequent air-gapped offline runs reuse cached CVE, CWE, CVSS, and vendor advisory links.
"""

from __future__ import annotations

import hashlib
import json
import socket
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional


def detect_connectivity(timeout: float = 2.0) -> bool:
    """Quickly test outbound reachability without leaking target data."""
    try:
        with socket.create_connection(("api.osv.dev", 443), timeout=timeout):
            return True
    except OSError:
        return False


def resolve_operating_mode(requested_mode: str = "auto") -> str:
    """Resolve 'auto' to 'online' or 'offline'; enforce explicit 'offline' or 'online'."""
    mode = (requested_mode or "auto").strip().lower()
    if mode == "offline":
        return "offline"
    if mode == "online":
        return "online"
    return "online" if detect_connectivity() else "offline"


def compute_file_hashes(file_path: Path) -> Dict[str, str]:
    """Compute SHA-256, SHA-512, and MD5 digests in a single streaming pass."""
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    hmd5 = hashlib.md5()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h256.update(chunk)
            h512.update(chunk)
            hmd5.update(chunk)
    return {
        "sha256": h256.hexdigest(),
        "sha512": h512.hexdigest(),
        "md5": hmd5.hexdigest(),
    }


class VulnerabilityIntelClient:
    """Queries online OSV/NVD services when mode=='online' and caches results for offline reuse."""

    def __init__(self, mode: str = "offline", cache_dir: Path = Path("data/intel_cache")) -> None:
        self.mode = resolve_operating_mode(mode)
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _cache_file(self, key: str) -> Path:
        safe = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in key)
        return self.cache_dir / f"{safe}.json"

    def lookup_cve(self, cve_id: str) -> Dict[str, Any]:
        """Retrieve CVE metadata (CVSS, CWE, advisory links) from NVD API v2 or local cache."""
        cid = cve_id.strip().upper()
        cfile = self._cache_file(f"nvd_{cid}")
        if cfile.exists():
            try:
                data = json.loads(cfile.read_text(encoding="utf-8"))
                data["source"] = "local_cache"
                return data
            except (OSError, ValueError):
                data = {}

        if self.mode != "online":
            return {"cve_id": cid, "source": "offline_unavailable", "requires_internet": True}

        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cid}"
        req = urllib.request.Request(url, headers={"User-Agent": "TIRtcp-Enterprise-Scanner/3.0"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                raw = json.loads(resp.read().decode("utf-8", errors="replace"))
            vulns = raw.get("vulnerabilities") or []
            if not vulns:
                return {"cve_id": cid, "source": "nvd_not_found"}
            cve_obj = vulns[0].get("cve", {})
            descs = [d.get("value", "") for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"]
            refs = [r.get("url") for r in cve_obj.get("references", []) if r.get("url")][:10]
            cwes: List[str] = []
            for w in cve_obj.get("weaknesses", []):
                for d in w.get("description", []):
                    if d.get("value", "").startswith("CWE-"):
                        cwes.append(d["value"])
            metrics = cve_obj.get("metrics", {})
            cvss_score = None
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    cvss_score = metrics[key][0].get("cvssData", {}).get("baseScore")
                    break
            result = {
                "cve_id": cid,
                "description": descs[0] if descs else "",
                "cvss_score": cvss_score,
                "cwes": sorted(set(cwes)),
                "reference_links": refs,
                "source": "nvd_online",
            }
            cfile.write_text(json.dumps(result, indent=2), encoding="utf-8")
            return result
        except Exception as exc:
            return {"cve_id": cid, "source": f"nvd_error:{type(exc).__name__}"}

    def lookup_package_osv(self, ecosystem: str, package_name: str, version: str) -> Dict[str, Any]:
        """Query OSV REST API for package vulnerabilities when online, or return cached result."""
        cfile = self._cache_file(f"osv_{ecosystem}_{package_name}_{version}")
        if cfile.exists():
            try:
                data = json.loads(cfile.read_text(encoding="utf-8"))
                data["source"] = "local_cache"
                return data
            except (OSError, ValueError):
                data = {}

        if self.mode != "online":
            return {"package": package_name, "version": version, "vulns": [], "source": "offline_skipped"}

        payload = json.dumps({"version": version, "package": {"name": package_name, "ecosystem": ecosystem}}).encode("utf-8")
        req = urllib.request.Request(
            "https://api.osv.dev/v1/query",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "TIRtcp-Enterprise-Scanner/3.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                raw = json.loads(resp.read().decode("utf-8", errors="replace"))
            vulns = [
                {
                    "id": v.get("id"),
                    "summary": v.get("summary", ""),
                    "aliases": v.get("aliases", []),
                    "references": [r.get("url") for r in v.get("references", []) if r.get("url")][:5],
                }
                for v in raw.get("vulns", [])
            ]
            result = {"package": package_name, "version": version, "vulns": vulns, "source": "osv_online"}
            cfile.write_text(json.dumps(result, indent=2), encoding="utf-8")
            return result
        except Exception as exc:
            return {"package": package_name, "version": version, "vulns": [], "source": f"osv_error:{type(exc).__name__}"}
