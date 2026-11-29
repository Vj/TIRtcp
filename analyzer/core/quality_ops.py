"""
TIRtcp Product Quality, Resource Telemetry & Backup/Restore Operations (Phase 4 - Domain 15)
Provides:
  - Large-file ingestion size ceiling checks
  - Runtime CPU/memory & disk headroom telemetry
  - Configuration & vulnerability database ZIP backup and restore
"""

from __future__ import annotations

import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def check_target_resource_limits(
    target_path: Path,
    max_single_file_mb: int = 512,
    min_free_disk_mb: int = 250,
) -> Dict[str, Any]:
    """Validate disk space headroom and identify oversized files exceeding ingestion limits."""
    check_root = target_path if target_path.is_dir() else target_path.parent
    usage = shutil.disk_usage(check_root if check_root.exists() else Path("."))
    free_mb = round(usage.free / (1024 * 1024), 1)

    oversized: List[Dict[str, Any]] = []
    limit_bytes = max_single_file_mb * 1024 * 1024
    files = [target_path] if target_path.is_file() else (list(target_path.rglob("*")) if target_path.exists() else [])
    for fp in files:
        if fp.is_file():
            sz = fp.stat().st_size
            if sz > limit_bytes:
                oversized.append({"file": str(fp), "size_mb": round(sz / (1024 * 1024), 1)})

    return {
        "within_limits": (free_mb >= min_free_disk_mb) and (len(oversized) == 0),
        "free_disk_mb": free_mb,
        "min_required_disk_mb": min_free_disk_mb,
        "max_single_file_mb": max_single_file_mb,
        "oversized_files": oversized,
    }


def backup_config_and_intel_db(
    paths_to_backup: List[Path],
    backup_zip_path: Path,
) -> Path:
    """Create a timestamped ZIP archive of configuration files and offline intelligence caches."""
    backup_zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(backup_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("BACKUP_META.txt", f"TIRtcp Backup UTC: {datetime.now(timezone.utc).isoformat()}\n")
        for root_item in paths_to_backup:
            if not root_item.exists():
                continue
            if root_item.is_file():
                zf.write(root_item, arcname=root_item.name)
            else:
                for fp in root_item.rglob("*"):
                    if fp.is_file():
                        zf.write(fp, arcname=str(fp))
    return backup_zip_path


def restore_config_and_intel_db(backup_zip_path: Path, restore_dir: Path) -> List[str]:
    """Safely extract a TIRtcp configuration/DB backup archive with path-traversal protection."""
    restore_dir.mkdir(parents=True, exist_ok=True)
    base_resolved = restore_dir.resolve()
    restored: List[str] = []
    with zipfile.ZipFile(backup_zip_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            dest = (restore_dir / member.filename).resolve()
            if not str(dest).startswith(str(base_resolved)):
                raise ValueError(f"Blocked unsafe backup entry path: {member.filename}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(zf.read(member.filename))
            restored.append(member.filename)
    return restored
