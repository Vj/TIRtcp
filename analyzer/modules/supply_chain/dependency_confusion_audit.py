from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

INTERNAL_NAME_PATTERNS = [
    re.compile(r"^@(corp|internal|company|private)[-/]", re.IGNORECASE),
    re.compile(r"-(internal|private|corp)$", re.IGNORECASE),
    re.compile(r"^(com|org)\.(internal|corp)\.", re.IGNORECASE),
]


def _looks_internal(name: str) -> bool:
    return any(p.search(name) for p in INTERNAL_NAME_PATTERNS)


def classify_direct_vs_transitive(lockfile_path: Path, manifest_path: Optional[Path] = None) -> Dict[str, Any]:
    direct: List[str] = []
    transitive: List[str] = []
    manifest_deps: set[str] = set()
    if manifest_path and manifest_path.exists():
        try:
            if manifest_path.suffix == ".json":
                manifest = json.loads(manifest_path.read_text(encoding="utf-8", errors="ignore"))
                manifest_deps = set((manifest.get("dependencies") or {}).keys()) | set((manifest.get("devDependencies") or {}).keys())
            else:
                for line in manifest_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        manifest_deps.add(re.split(r"[=<>\[; ]", line, maxsplit=1)[0].strip())
        except Exception:
            manifest_deps = set()

    lock_names: List[str] = []
    try:
        if lockfile_path.suffix == ".json":
            lock = json.loads(lockfile_path.read_text(encoding="utf-8", errors="ignore"))
            lock_names = list((lock.get("packages") or lock.get("dependencies") or {}).keys())
        else:
            lock_names = [
                re.split(r"[=<>\[; ]", ln.strip(), maxsplit=1)[0]
                for ln in lockfile_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if ln.strip() and not ln.startswith("#")
            ]
    except Exception:
        lock_names = []

    for raw_name in lock_names:
        name = raw_name.lstrip("./")
        if name.startswith("@"):
            parts = name.split("@")
            name = "@" + parts[1] if len(parts) > 1 else name
        else:
            name = name.split("@")[0]
        if not name:
            continue
        if manifest_deps and name in manifest_deps:
            direct.append(name)
        elif manifest_deps:
            transitive.append(name)
        else:
            direct.append(name)

    return {
        "direct_count": len(direct),
        "transitive_count": len(transitive),
        "direct_sample": sorted(set(direct))[:25],
        "transitive_sample": sorted(set(transitive))[:25],
        "manifest_available": bool(manifest_deps),
    }


def audit_dependency_confusion_risk(package_names: List[str], ecosystem: str = "npm") -> List[Finding]:
    flagged = [n for n in package_names if _looks_internal(n)]
    if flagged:
        return [
            Finding(
                check_id="TCP-SCA-002",
                title="Potential Dependency Confusion Risk ? Internal-Looking Package Names",
                category="Software Supply Chain",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_asset=f"{ecosystem} dependency manifest",
                summary=f"{len(flagged)} internal-looking package(s) lack explicit private registry pinning.",
                evidence={"flagged_packages": flagged[:25], "ecosystem": ecosystem},
                remediation="Pin internal scopes/packages to a private registry and disable fallback to public registries.",
            )
        ]
    return [
        Finding(
            check_id="TCP-SCA-002",
            title="Dependency Confusion Risk ? No Internal-Looking Package Names Found",
            category="Software Supply Chain",
            status=FindingStatus.VERIFIED_PASS,
            severity=Severity.INFO,
            confidence=Confidence.MEDIUM,
            affected_asset=f"{ecosystem} dependency manifest",
            summary="No internal-looking package names were found.",
            evidence={"ecosystem": ecosystem},
        )
    ]


def verify_package_integrity(declared_packages: List[Dict[str, Any]]) -> List[Finding]:
    mismatches = [
        p for p in declared_packages
        if p.get("declared_hash") and p.get("sbom_hash") and p["declared_hash"] != p["sbom_hash"]
    ]
    missing = [p for p in declared_packages if not p.get("declared_hash")]
    findings: List[Finding] = []
    if mismatches:
        findings.append(
            Finding(
                check_id="TCP-SCA-003",
                title="Package Integrity Verification Failed ? Hash Mismatch",
                category="Software Supply Chain",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_asset="Dependency lockfile",
                summary=f"{len(mismatches)} package(s) have lockfile hashes mismatching SBOM hashes.",
                evidence={"mismatched_packages": mismatches[:10]},
                remediation="Re-fetch affected packages from trusted registries and enforce lockfile hash checks.",
            )
        )
    if missing:
        findings.append(
            Finding(
                check_id="TCP-SCA-003",
                title="Package Integrity Hashes Not Declared",
                category="Software Supply Chain",
                status=FindingStatus.NOT_ASSESSED,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_asset="Dependency lockfile",
                summary=f"{len(missing)} package(s) lack declared integrity hashes.",
                evidence={"missing_hash_packages": [p.get("name") for p in missing][:25]},
                remediation="Regenerate lockfile with integrity hashes enabled.",
            )
        )
    if not mismatches and not missing:
        findings.append(
            Finding(
                check_id="TCP-SCA-003",
                title="Package Integrity Verification Passed",
                category="Software Supply Chain",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset="Dependency lockfile",
                summary="All declared packages have matching integrity hashes.",
                evidence={},
            )
        )
    return findings
