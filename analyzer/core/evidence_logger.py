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
