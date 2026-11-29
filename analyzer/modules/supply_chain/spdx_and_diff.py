"""
TIRtcp SPDX 2.3 SBOM Generator & Release SBOM Diff Engine (Phase 1 - Domain 6)
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def export_spdx_sbom(target_name: str, components: List[Dict[str, Any]], out_path: Path) -> Path:
    """Write an SPDX 2.3 JSON SBOM for detected dependencies and native DLLs."""
    packages = []
    for idx, comp in enumerate(components, start=1):
        name = str(comp.get("name") or f"component-{idx}")
        version = str(comp.get("version") or "unknown")
        pkg: Dict[str, Any] = {
            "SPDXID": f"SPDXRef-Package-{idx}",
            "name": name,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": str(comp.get("license") or "NOASSERTION"),
        }
        if comp.get("sha256"):
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": comp["sha256"]}]
        packages.append(pkg)

    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"TIRtcp-SBOM-{target_name}",
        "documentNamespace": f"https://tirtcp.local/spdx/{target_name}/{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: TIRtcp-3.1.0"],
        },
        "packages": packages,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(spdx_doc, indent=2), encoding="utf-8")
    return out_path


def diff_spdx_sboms(old_spdx_path: Path, new_spdx_path: Path) -> Dict[str, Any]:
    """Compare two SPDX 2.3 SBOM files to highlight added, removed, and version-shifted components."""
    old_doc = json.loads(old_spdx_path.read_text(encoding="utf-8"))
    new_doc = json.loads(new_spdx_path.read_text(encoding="utf-8"))

    old_map = {p["name"]: p.get("versionInfo", "unknown") for p in old_doc.get("packages", [])}
    new_map = {p["name"]: p.get("versionInfo", "unknown") for p in new_doc.get("packages", [])}

    added = sorted(set(new_map) - set(old_map))
    removed = sorted(set(old_map) - set(new_map))
    changed = [
        {"component": k, "old_version": old_map[k], "new_version": new_map[k]}
        for k in sorted(set(old_map) & set(new_map))
        if old_map[k] != new_map[k]
    ]
    return {
        "added_components": added,
        "removed_components": removed,
        "version_changes": changed,
    }
