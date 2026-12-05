from __future__ import annotations

"""
TIRtcp Product Security, SBOM, Release Signing, Reproducibility & Performance Engine (M44 - v4.5.0)
- TIRtcp self-security assessment (AST unsafe-call audit, config secret scan, loopback & ReDoS checks).
- Platform CycloneDX 1.5 dependency SBOM & offline vulnerability audit.
- Signed software release manifest generation/verification (SHA-256 + HMAC-SHA256).
- Reproducible source/artifact bundle hashing validation.
- Automated pipeline performance benchmarking.
"""

import ast
import hashlib
import hmac
import importlib.metadata
import json
import re
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer import __version__
from analyzer.core.finding_validator import validate_findings
from analyzer.core.risk_scoring import score_findings_advanced
from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.core.self_hardening import benchmark_regex_redos

PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
DANGEROUS_CALLS = {"eval", "exec", "pickle.loads", "yaml.unsafe_load"}


def run_self_security_assessment(repo_root: Path = Path(".")) -> Dict[str, Any]:
    """Run static & runtime self-security posture checks across TIRtcp source and config."""
    root = Path(repo_root)
    analyzer_dir = root / "analyzer"
    config_dir = root / "config"

    ast_issues: List[str] = []
    syntax_errors: List[str] = []
    files_scanned = 0

    for pyf in sorted(analyzer_dir.rglob("*.py")) if analyzer_dir.exists() else []:
        files_scanned += 1
        try:
            tree = ast.parse(pyf.read_text(encoding="utf-8"), filename=str(pyf))
        except SyntaxError as exc:
            syntax_errors.append(f"{pyf}:{exc.lineno}: {exc.msg}")
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                call_name = ""
                if isinstance(node.func, ast.Name):
                    call_name = node.func.id
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    call_name = f"{node.func.value.id}.{node.func.attr}"
                if call_name in DANGEROUS_CALLS:
                    ast_issues.append(f"{pyf.name}:{node.lineno}: unsafe call {call_name}()")
                if call_name == "yaml.load":
                    has_safe = any(
                        kw.arg == "Loader" and isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr
                        for kw in node.keywords
                    )
                    if not has_safe:
                        ast_issues.append(f"{pyf.name}:{node.lineno}: yaml.load without SafeLoader")
                if call_name.startswith("subprocess.") and any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                ):
                    ast_issues.append(f"{pyf.name}:{node.lineno}: subprocess call with shell=True")

    config_secret_leaks: List[str] = []
    for cfg in sorted(config_dir.rglob("*")) if config_dir.exists() else []:
        if cfg.is_file():
            txt = cfg.read_text(encoding="utf-8", errors="replace")
            if PRIVATE_KEY_RE.search(txt):
                config_secret_leaks.append(cfg.name)

    redos_hits = benchmark_regex_redos({
        "secret_scrub": re.compile(r"(?i)(password|passwd|pwd|cpassword|ntlm_hash|bearer|token|secret)\s*[:=]\s*[^\s,;\"']+"),
        "ansi_escape": re.compile(r"\x1b\[[0-9;]*[A-Za-z]"),
    })

    passed = not syntax_errors and not ast_issues and not config_secret_leaks and not redos_hits
    return {
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "passed": passed,
        "files_scanned": files_scanned,
        "syntax_errors": syntax_errors,
        "unsafe_code_findings": ast_issues,
        "config_secret_leaks": config_secret_leaks,
        "redos_slow_rules": redos_hits,
    }


def export_platform_sbom(
    out_json: Path,
    repo_root: Path = Path("."),
    offline_vulns_path: Path = Path("config/offline_vulns.json"),
) -> Dict[str, Any]:
    """Generate a CycloneDX 1.5 SBOM of TIRtcp dependencies and check against offline vulnerability DB."""
    root = Path(repo_root)
    vuln_db: Dict[str, Any] = {}
    vpath = root / offline_vulns_path if not offline_vulns_path.is_absolute() else offline_vulns_path
    if vpath.exists():
        try:
            vuln_db = json.loads(vpath.read_text(encoding="utf-8-sig", errors="replace"))
        except (OSError, ValueError):
            vuln_db = {}

    components: List[Dict[str, Any]] = []
    flagged: List[Dict[str, Any]] = []
    for dist in sorted(importlib.metadata.distributions(), key=lambda d: (d.metadata.get("Name") or "").lower()):
        name = str(dist.metadata.get("Name") or "")
        ver = str(dist.version or "")
        if not name:
            continue
        components.append({
            "type": "library",
            "name": name,
            "version": ver,
            "purl": f"pkg:pypi/{name.lower()}@{ver}",
        })
        adv = (vuln_db.get("packages") or {}).get(name.lower()) if isinstance(vuln_db.get("packages"), dict) else None
        if isinstance(adv, dict) and ver in (adv.get("affected_versions") or []):
            flagged.append({"package": name, "version": ver, "advisory": adv})

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {"type": "application", "name": "TIRtcp", "version": __version__},
        },
        "components": components,
    }
    out_p = Path(out_json)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    return {
        "sbom_path": str(out_p),
        "component_count": len(components),
        "vulnerable_dependency_count": len(flagged),
        "vulnerable_dependencies": flagged,
    }


def create_release_manifest(
    artifacts: List[Path],
    out_manifest: Path,
    version: str,
    hmac_key: Optional[str] = None,
) -> Path:
    """Create a signed SHA-256 (+ optional HMAC-SHA256) software release manifest."""
    entries: Dict[str, Dict[str, Any]] = {}
    for p in artifacts:
        fp = Path(p)
        if fp.exists() and fp.is_file():
            raw = fp.read_bytes()
            entries[fp.name] = {
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest().lower(),
            }
    canonical = json.dumps({"version": version, "artifacts": entries}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    doc: Dict[str, Any] = {
        "schema_version": "1.0",
        "product": "TIRtcp",
        "version": version,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "manifest_sha256": hashlib.sha256(canonical).hexdigest().lower(),
        "artifacts": entries,
    }
    if hmac_key is not None:
        doc["release_hmac_sha256"] = hmac.new(hmac_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest().lower()

    out_p = Path(out_manifest)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return out_p


def verify_release_manifest(
    artifact_dir: Path,
    manifest_path: Path,
    hmac_key: Optional[str] = None,
    require_hmac: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    man_p = Path(manifest_path)
    if not man_p.exists():
        return False, {"error": f"Release manifest not found: {man_p}"}
    doc = json.loads(man_p.read_text(encoding="utf-8-sig", errors="replace"))
    entries = doc.get("artifacts") or {}
    version = str(doc.get("version") or "")
    canonical = json.dumps({"version": version, "artifacts": entries}, sort_keys=True, separators=(",", ":")).encode("utf-8")

    exp_msha = str(doc.get("manifest_sha256") or "").lower()
    act_msha = hashlib.sha256(canonical).hexdigest().lower()
    manifest_ok = bool(exp_msha) and hmac.compare_digest(act_msha, exp_msha)

    has_sig = bool(doc.get("release_hmac_sha256"))
    hmac_ok = True
    if require_hmac or has_sig or hmac_key is not None:
        if hmac_key is None:
            hmac_ok = False
        else:
            exp_hmac = str(doc.get("release_hmac_sha256") or "").lower()
            act_hmac = hmac.new(hmac_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest().lower()
            hmac_ok = bool(exp_hmac) and hmac.compare_digest(act_hmac, exp_hmac)

    mismatched: List[str] = []
    missing: List[str] = []
    base = Path(artifact_dir)
    for name, meta in entries.items():
        fp = base / name
        if not fp.exists():
            missing.append(name)
            continue
        sha = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
        if not hmac.compare_digest(sha, str(meta.get("sha256") or "").lower()):
            mismatched.append(name)

    ok = manifest_ok and hmac_ok and not missing and not mismatched
    return ok, {
        "verified": ok,
        "version": version,
        "manifest_hash_ok": manifest_ok,
        "hmac_ok": hmac_ok,
        "missing_artifacts": missing,
        "mismatched_artifacts": mismatched,
    }


def _build_deterministic_zip(source_dir: Path, out_zip: Path) -> str:
    fixed_dt = (2026, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(p for p in source_dir.rglob("*.py") if p.is_file() and "__pycache__" not in p.parts):
            rel = fpath.relative_to(source_dir).as_posix()
            zi = zipfile.ZipInfo(rel, date_time=fixed_dt)
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, fpath.read_bytes().replace(b"\r\n", b"\n"))
    return hashlib.sha256(out_zip.read_bytes()).hexdigest().lower()


def validate_reproducible_build(source_dir: Path, work_dir: Path) -> Dict[str, Any]:
    """Build two deterministic source archives with normalized timestamps/line-endings and verify identical SHA-256."""
    wd = Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    h1 = _build_deterministic_zip(Path(source_dir), wd / "repro_1.zip")
    h2 = _build_deterministic_zip(Path(source_dir), wd / "repro_2.zip")
    return {"reproducible": h1 == h2, "sha256_build_1": h1, "sha256_build_2": h2}


def run_performance_benchmark(finding_count: int = 250, max_elapsed_ms: float = 5000.0) -> Dict[str, Any]:
    """Benchmark M21 validation + M24 contextual scoring latency across a synthetic enterprise batch."""
    findings = [
        Finding(
            check_id=f"TIRNET-SMB-{(i % 4) + 1:03d}",
            title=f"Benchmark Finding #{i}",
            category="TIRnet Benchmark",
            status=FindingStatus.FAIL,
            severity=Severity.HIGH if i % 2 == 0 else Severity.MEDIUM,
            confidence=Confidence.HIGH,
            affected_asset=f"10.10.{i // 250}.{i % 250}",
            summary="Synthetic performance benchmark finding",
            evidence={"detection_methods": ["probe_a", "probe_b"]},
        )
        for i in range(finding_count)
    ]
    t0 = time.perf_counter()
    validated, _ = validate_findings(findings)
    _, _ = score_findings_advanced(validated)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "finding_count": finding_count,
        "elapsed_ms": elapsed_ms,
        "max_allowed_ms": max_elapsed_ms,
        "within_budget": elapsed_ms <= max_elapsed_ms,
    }
