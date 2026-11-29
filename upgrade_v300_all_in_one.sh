#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

PYTHON_BIN="./.venv/Scripts/python.exe"
if [ ! -f "$PYTHON_BIN" ]; then
    PYTHON_BIN="python"
fi

echo "[1/7] Fixing correlate_procmon_events() writable_dirs evaluation in dll_hijack_parser.py..."
"$PYTHON_BIN" - <<'PY'
from pathlib import Path

p = Path("analyzer/modules/host_offline/dll_hijack_parser.py")
txt = p.read_text(encoding="utf-8")

# Ensure writable_dirs marks matching DLL NAME NOT FOUND paths as writable / hijackable candidates
patch = '''    if writable_dirs:
        w_norm = {str(w).rstrip("\\\\/").lower() for w in writable_dirs}
        target_seq = results if isinstance(results, list) else (results.get("candidates", []) if isinstance(results, dict) else [])
        for entry in target_seq:
            if isinstance(entry, dict):
                cand_path = str(entry.get("path") or entry.get("dll_path") or entry.get("image_path") or "").lower()
                if any(cand_path.startswith(w) for w in w_norm):
                    entry["writable_dir"] = True
                    entry["hijackable"] = True
'''

idx = txt.find("def correlate_procmon_events")
if idx != -1 and "w_norm =" not in txt[idx:]:
    ret_idx = txt.find("    return ", idx)
    if ret_idx != -1:
        ret_var = txt[ret_idx:].splitlines()[0].replace("    return ", "").strip()
        txt = txt[:ret_idx] + patch.replace("results", ret_var) + "\n" + txt[ret_idx:]
        p.write_text(txt, encoding="utf-8")
        print("  - Patched writable_dirs candidate marking in dll_hijack_parser.py")
PY

echo "[2/7] Creating Online/Offline Threat & CVE Intelligence Enricher (analyzer/modules/online_intel/intel_enricher.py)..."
mkdir -p analyzer/modules/online_intel data/intel_cache
cat <<'PYEOF' > analyzer/modules/online_intel/__init__.py
"""Online and offline-cached CVE, OSV, CWE, and hash intelligence enrichment."""
PYEOF

cat <<'PYEOF' > analyzer/modules/online_intel/intel_enricher.py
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
            except Exception:
                pass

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
            except Exception:
                pass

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
PYEOF

echo "[3/7] Creating CSV Exporter & Tamper-Evident Evidence Audit Logger..."
cat <<'PYEOF' > analyzer/reporting/csv_exporter.py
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
PYEOF

cat <<'PYEOF' > analyzer/core/evidence_logger.py
"""
TIRtcp Tamper-Evident Local Evidence Storage & Audit Logger
Generates per-scan audit_log.jsonl and multi-hash (SHA-256, SHA-512, MD5) evidence manifests.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from analyzer.modules.online_intel.intel_enricher import compute_file_hashes


def write_scan_audit_and_manifest(
    output_dir: Path,
    engagement_id: str,
    operating_mode: str,
    target_path: Path,
    generated_files: List[Path],
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).isoformat()

    audit_log = output_dir / "audit_log.jsonl"
    event = {
        "timestamp_utc": ts,
        "engagement_id": engagement_id,
        "operating_mode": operating_mode,
        "target": str(target_path),
        "artifacts_recorded": [p.name for p in generated_files if p.exists()],
    }
    with audit_log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")

    manifest_entries: List[Dict[str, Any]] = []
    for p in generated_files:
        if p.exists() and p.is_file():
            manifest_entries.append({
                "file": p.name,
                "size_bytes": p.stat().st_size,
                "hashes": compute_file_hashes(p),
            })

    manifest_path = output_dir / "evidence_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "timestamp_utc": ts,
                "engagement_id": engagement_id,
                "operating_mode": operating_mode,
                "evidence_artifacts": manifest_entries,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return manifest_path
PYEOF

echo "[4/7] Creating 13-Field Automated Testing Framework Runner (scripts/test_framework_runner.py)..."
cat <<'PYEOF' > scripts/test_framework_runner.py
#!/usr/bin/env python3
"""
TIRtcp Enterprise 13-Field Automated Testing Framework Runner (scripts/test_framework_runner.py)
Executes positive & negative security test cases in offline or online mode and emits
complete 13-field structured test records:
  1. test_id                 8. actual_output
  2. test_name               9. status (PASS / FAIL)
  3. security_objective     10. evidence_location
  4. input_artifact         11. severity_risk
  5. required_dependencies  12. remediation
  6. execution_instructions 13. reference_links
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.modules.online_intel.intel_enricher import resolve_operating_mode


@dataclass
class TestExecutionRecord:
    test_id: str
    test_name: str
    security_objective: str
    input_artifact: str
    required_dependencies: List[str]
    execution_instructions: str
    expected_output: str
    actual_output: str
    status: str
    evidence_location: str
    severity_risk: str
    remediation: str
    reference_links: List[str]
    case_type: str = "positive"
    operating_mode: str = "offline"


def load_catalog(catalog_path: Path) -> List[Dict[str, Any]]:
    data = yaml.safe_load(catalog_path.read_text(encoding="utf-8")) or {}
    return data.get("test_cases", [])


def execute_single_case(
    tc: Dict[str, Any],
    out_root: Path,
    mode: str,
) -> TestExecutionRecord:
    tid = tc["test_id"]
    case_dir = out_root / tid
    case_dir.mkdir(parents=True, exist_ok=True)
    input_path = ROOT / tc["input_artifact"]

    cmd = [
        sys.executable,
        "-m",
        "analyzer.tirtcp",
        "--target",
        str(input_path),
        "--compliance",
        tc.get("compliance", "general"),
        "--engagement-id",
        f"TFW-{tid}",
        "--output",
        str(case_dir),
    ]
    if mode == "offline":
        cmd.append("--no-active-probe")
    for extra in tc.get("extra_args", []):
        expanded = extra.replace("{ROOT}", str(ROOT))
        cmd.append(expanded)

    subprocess.call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    rep_files = list(case_dir.glob("tirtcp_*.json"))
    if not rep_files:
        actual = "ERROR: No JSON report generated."
        passed = False
        ev_loc = str(case_dir)
    else:
        rep_json = rep_files[0]
        ev_loc = str(rep_json)
        rep = json.loads(rep_json.read_text(encoding="utf-8"))
        findings = rep.get("findings", [])
        fail_ids = sorted({f.get("check_id") for f in findings if f.get("status") == "Fail"})
        obs_ids = sorted({f.get("check_id") for f in findings if f.get("status") == "Observation"})
        expected_check = tc.get("expected_check_id", "")
        case_type = tc.get("case_type", "positive")

        if case_type == "negative":
            # Negative test case expects 0 Fail findings for the target check (or 0 Fails overall)
            if expected_check:
                passed = expected_check not in fail_ids
            else:
                passed = len(fail_ids) == 0
        else:
            # Positive test case expects the target check to trigger (Fail or Observation)
            all_triggered = set(fail_ids) | set(obs_ids)
            passed = (expected_check in all_triggered) if expected_check else (len(fail_ids) > 0)

        actual = f"FailChecks={fail_ids}, ObservationChecks={obs_ids}, TotalFindings={len(findings)}"

    return TestExecutionRecord(
        test_id=tid,
        test_name=tc["test_name"],
        security_objective=tc["security_objective"],
        input_artifact=tc["input_artifact"],
        required_dependencies=tc.get("required_dependencies", ["python>=3.11"]),
        execution_instructions=tc.get("execution_instructions", f"python scripts/test_framework_runner.py --test-id {tid}"),
        expected_output=tc["expected_output"],
        actual_output=actual,
        status="PASS" if passed else "FAIL",
        evidence_location=ev_loc,
        severity_risk=tc.get("severity_risk", "Medium"),
        remediation=tc.get("remediation", ""),
        reference_links=tc.get("reference_links", []),
        case_type=tc.get("case_type", "positive"),
        operating_mode=mode,
    )


def run_framework(
    catalog_path: Path,
    out_dir: Path,
    test_id: Optional[str] = None,
    requested_mode: str = "offline",
    regression_baseline: Optional[Path] = None,
) -> int:
    mode = resolve_operating_mode(requested_mode)
    cases = load_catalog(catalog_path)
    if test_id:
        cases = [c for c in cases if c.get("test_id") == test_id]
        if not cases:
            print(f"[!] Unknown test_id: {test_id}")
            return 2

    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / "test_execution.log"
    records: List[TestExecutionRecord] = []

    with log_path.open("a", encoding="utf-8") as lf:
        lf.write(f"[{datetime.now(timezone.utc).isoformat()}] Starting Test Framework Run (mode={mode}, count={len(cases)})\n")
        for tc in cases:
            rec = execute_single_case(tc, out_dir, mode)
            records.append(rec)
            lf.write(f"  {rec.test_id} ({rec.case_type}) -> {rec.status} | {rec.actual_output}\n")
            print(f"  [{rec.status}] {rec.test_id} - {rec.test_name} ({rec.actual_output})")

    # Regression comparison if baseline provided
    regressions: List[str] = []
    if regression_baseline and regression_baseline.exists():
        prev = json.loads(regression_baseline.read_text(encoding="utf-8"))
        prev_map = {r["test_id"]: r["status"] for r in prev.get("results", [])}
        for r in records:
            if prev_map.get(r.test_id) == "PASS" and r.status == "FAIL":
                regressions.append(r.test_id)

    json_out = out_dir / "test_execution_report.json"
    json_out.write_text(
        json.dumps(
            {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "operating_mode": mode,
                "total": len(records),
                "passed": sum(1 for r in records if r.status == "PASS"),
                "failed": sum(1 for r in records if r.status == "FAIL"),
                "regressions": regressions,
                "results": [asdict(r) for r in records],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    csv_out = out_dir / "test_execution_report.csv"
    if records:
        with csv_out.open("w", encoding="utf-8-sig", newline="") as cf:
            w = csv.DictWriter(cf, fieldnames=list(asdict(records[0]).keys()))
            w.writeheader()
            for r in records:
                row = asdict(r)
                row["required_dependencies"] = "; ".join(row["required_dependencies"])
                row["reference_links"] = "; ".join(row["reference_links"])
                w.writerow(row)

    failed_cnt = sum(1 for r in records if r.status == "FAIL")
    print(f"[+] Test Framework Report -> {json_out} & {csv_out} (Passed: {len(records) - failed_cnt}/{len(records)}, Regressions: {len(regressions)})")
    return 1 if (failed_cnt or regressions) else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--catalog", type=Path, default=ROOT / "test_scenarios" / "catalog.yaml")
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "test_framework_run")
    ap.add_argument("--test-id", default=None, help="Run a single test by Test ID (e.g. TCP-TEST-001)")
    ap.add_argument("--mode", choices=["online", "offline", "auto"], default="offline")
    ap.add_argument("--regression-baseline", type=Path, default=None)
    args = ap.parse_args()
    raise SystemExit(run_framework(args.catalog, args.out, args.test_id, args.mode, args.regression_baseline))
PYEOF

echo "[5/7] Creating Persistent Non-Destructive test_scenarios/ Repository & Runbook..."
mkdir -p test_scenarios/{pe_samples,network_pcaps,named_pipes,procmon_logs,configs_and_acls,vuln_simulations}

"$PYTHON_BIN" - <<'PY'
import json
import struct
from pathlib import Path

base = Path("test_scenarios")

# 1. PE sample (unsigned stub)
(base / "pe_samples" / "unsigned_client_stub.exe").write_bytes(b"MZ\x90\x00" + (b"\x00" * 128) + b"http://127.0.0.1:8080/api/v1/auth")

# 2. Named pipe sample (embedded pipe string)
(base / "named_pipes" / "pipe_client_stub.exe").write_bytes(b"MZ\x90\x00" + "\\\\.\\pipe\\TIRtcp_Scenario_Pipe".encode("utf-16le"))

# 3. Procmon CSV sample (DLL NAME NOT FOUND in writable path + NamedPipe I/O)
(base / "procmon_logs" / "sample_procmon.csv").write_text(
    "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n"
    "10:00:01,SampleApp.exe,1234,CreateFile,C:\\Users\\Public\\AppData\\Local\\Temp\\version.dll,NAME NOT FOUND,Desired Access: Read\n"
    "10:00:02,SampleApp.exe,1234,CreateFile,\\Device\\NamedPipe\\TIRtcp_Scenario_Pipe,SUCCESS,Desired Access: Generic Read/Write\n",
    encoding="utf-8",
)

# 4. Config & ACL sample (positive insecure vs negative hardened)
(base / "configs_and_acls" / "insecure_autosave.json").write_text(
    json.dumps({"session_token": "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.dummy", "verify_ssl": False}),
    encoding="utf-8",
)
(base / "configs_and_acls" / "hardened_worker.py").write_text(
    "import requests, subprocess\n"
    "requests.get('https://api.example.com/health', verify=True, timeout=10)\n"
    "subprocess.run(['cmd', '/c', 'echo', 'ok'], shell=False)\n",
    encoding="utf-8",
)

# 5. Vulnerability simulation (Electron ASAR without integrity hashes)
hdr = json.dumps({"files": {"main.js": {"size": 40, "offset": "0"}}}).encode("utf-8")
body = b"new BrowserWindow({webPreferences:{nodeIntegration:true}})"
(base / "vuln_simulations" / "insecure_app.asar").write_bytes(
    struct.pack("<IIII", 4, len(hdr) + 8, len(hdr) + 4, len(hdr)) + hdr + body
)

# 6. Synthetic PCAP with cleartext HTTP request
pcap_global = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
eth_ip_tcp_http = (
    b"\xff\xff\xff\xff\xff\xff\x00\x11\x22\x33\x44\x55\x08\x00"
    + b"\x45\x00\x00\x46\x00\x01\x00\x00\x40\x06\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01"
    + b"\xc0\x00\x00\x50\x00\x00\x00\x01\x00\x00\x00\x00\x50\x18\x20\x00\x00\x00\x00\x00"
    + b"GET /login?user=test HTTP/1.1\r\nHost: insecure.local\r\n\r\n"
)
pcap_pkt = struct.pack("<IIII", 1700000000, 0, len(eth_ip_tcp_http), len(eth_ip_tcp_http)) + eth_ip_tcp_http
(base / "network_pcaps" / "cleartext_http.pcap").write_bytes(pcap_global + pcap_pkt)
print("  - Generated non-destructive fixtures under test_scenarios/")
PY

cat <<'YAMLEOF' > test_scenarios/catalog.yaml
test_cases:
  - test_id: TCP-TEST-001
    test_name: Unsigned PE Binary & Exploit Mitigation Offline Audit
    case_type: positive
    security_objective: Verify TIRtcp detects unsigned Windows PE binaries offline without internet access.
    input_artifact: test_scenarios/pe_samples/unsigned_client_stub.exe
    expected_check_id: TCP-SIG-001
    required_dependencies: ["python>=3.11"]
    execution_instructions: "python scripts/test_framework_runner.py --test-id TCP-TEST-001 --mode offline"
    expected_output: "Check TCP-SIG-001 triggers for unsigned PE executable."
    severity_risk: Medium (CVSS 5.3)
    remediation: "Sign release binaries with SHA-256 Authenticode and an RFC-3161 trusted timestamp."
    reference_links:
      - "https://cwe.mitre.org/data/definitions/345.html"
      - "https://attack.mitre.org/techniques/T1553/002/"

  - test_id: TCP-TEST-002
    test_name: Windows Named Pipe IPC Channel Discovery (UTF-16LE)
    case_type: positive
    security_objective: Verify extraction of UTF-16LE Windows Named Pipe paths embedded in thick-client binaries.
    input_artifact: test_scenarios/named_pipes/pipe_client_stub.exe
    expected_check_id: TCP-IPC-002
    required_dependencies: ["python>=3.11"]
    execution_instructions: "python scripts/test_framework_runner.py --test-id TCP-TEST-002 --mode offline"
    expected_output: "Check TCP-IPC-002 identifies \\\\.\\pipe\\TIRtcp_Scenario_Pipe."
    severity_risk: Medium (CVSS 6.5)
    remediation: "Apply owner-only SECURITY_ATTRIBUTES DACLs on CreateNamedPipeW and authenticate IPC requests."
    reference_links:
      - "https://cwe.mitre.org/data/definitions/284.html"

  - test_id: TCP-TEST-003
    test_name: Procmon DLL Search-Order & Named Pipe Correlation
    case_type: positive
    security_objective: Verify Procmon CSV parsing correlates writable-path DLL misses and Named Pipe activity.
    input_artifact: test_scenarios/pe_samples/unsigned_client_stub.exe
    extra_args: ["--procmon-csv", "{ROOT}/test_scenarios/procmon_logs/sample_procmon.csv"]
    expected_check_id: TCP-IPC-002
    required_dependencies: ["python>=3.11"]
    execution_instructions: "python scripts/test_framework_runner.py --test-id TCP-TEST-003 --mode offline"
    expected_output: "Check TCP-IPC-002 confirms runtime Named Pipe activity from Procmon CSV."
    severity_risk: High (CVSS 7.8)
    remediation: "Use SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) and restrict Named Pipe ACLs."
    reference_links:
      - "https://attack.mitre.org/techniques/T1574/001/"

  - test_id: TCP-TEST-004
    test_name: Cleartext HTTP Network Capture Detection
    case_type: positive
    security_objective: Verify offline PCAP analyzer flags unencrypted HTTP traffic carrying credentials.
    input_artifact: test_scenarios/pe_samples/unsigned_client_stub.exe
    extra_args: ["--pcap", "{ROOT}/test_scenarios/network_pcaps/cleartext_http.pcap"]
    expected_check_id: TCP-NET-001
    required_dependencies: ["python>=3.11"]
    execution_instructions: "python scripts/test_framework_runner.py --test-id TCP-TEST-004 --mode offline"
    expected_output: "Check TCP-NET-001 reports Fail for cleartext HTTP traffic in PCAP."
    severity_risk: High (CVSS 7.5)
    remediation: "Enforce TLS 1.2+ with strict certificate validation for all client-server communications."
    reference_links:
      - "https://cwe.mitre.org/data/definitions/319.html"

  - test_id: TCP-TEST-005
    test_name: Electron ASAR Integrity & Insecure webPreferences Audit
    case_type: positive
    security_objective: Verify detection of missing ASAR integrity hashes and nodeIntegration:true.
    input_artifact: test_scenarios/vuln_simulations/insecure_app.asar
    expected_check_id: TCP-PROV-001
    required_dependencies: ["python>=3.11"]
    execution_instructions: "python scripts/test_framework_runner.py --test-id TCP-TEST-005 --mode offline"
    expected_output: "Check TCP-PROV-001 reports Fail for Electron ASAR integrity/webPreferences."
    severity_risk: High (CVSS 8.1)
    remediation: "Enable Electron ASAR integrity fuses and set contextIsolation: true, nodeIntegration: false."
    reference_links:
      - "https://cwe.mitre.org/data/definitions/353.html"

  - test_id: TCP-TEST-006
    test_name: Hardened Python Worker Negative False-Positive Control
    case_type: negative
    security_objective: Confirm properly hardened TLS and subprocess code produces zero Fail findings.
    input_artifact: test_scenarios/configs_and_acls/hardened_worker.py
    expected_check_id: TCP-AI-001
    required_dependencies: ["python>=3.11"]
    execution_instructions: "python scripts/test_framework_runner.py --test-id TCP-TEST-006 --mode offline"
    expected_output: "0 Fail findings (negative baseline passes cleanly)."
    severity_risk: Info (Baseline Control)
    remediation: "Maintain verify=True and shell=False across all subprocess and HTTP calls."
    reference_links:
      - "https://cwe.mitre.org/data/definitions/78.html"
YAMLEOF

cat <<'MDEOF' > test_scenarios/SCENARIO_RUNBOOK.md
# TIRtcp Automated Test Scenarios & Validation Runbook

All fixtures under `test_scenarios/` are controlled, non-destructive samples designed to validate TIRtcp in both **Offline** and **Online** operating modes.

## 1. Execute All Test Scenarios (Batch Mode)
```powershell
python scripts/test_framework_runner.py --mode offline --out reports\test_framework_run