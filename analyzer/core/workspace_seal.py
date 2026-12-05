from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SEAL_FILENAME = "SEAL_MANIFEST.json"


def _canonical_digest_bytes(files_map: Dict[str, str], engagement_id: str, sealed_utc: str) -> bytes:
    canonical = json.dumps(
        {"engagement_id": engagement_id, "sealed_utc": sealed_utc, "files": files_map},
        sort_keys=True,
        separators=(",", ":"),
    )
    return canonical.encode("utf-8")


def _checkpoint_sqlite_wal(base: Path) -> None:
    """Flush and truncate SQLite WAL journals before sealing so no transient -wal/-shm files are hashed."""
    import sqlite3

    for db_p in base.rglob("*.db"):
        if db_p.is_file():
            conn = sqlite3.connect(str(db_p))
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                conn.execute("PRAGMA journal_mode=DELETE;")
                conn.commit()
            except sqlite3.Error:
                pass
            finally:
                conn.close()


def seal_output_directory(
    out_dir: Path,
    engagement_id: str,
    hmac_key: Optional[str] = None,
) -> Path:
    """Create a tamper-evident SHA-256 (+ optional HMAC-SHA256) SEAL_MANIFEST.json for an engagement directory."""
    base = Path(out_dir)
    base.mkdir(parents=True, exist_ok=True)
    _checkpoint_sqlite_wal(base)

    files_map: Dict[str, str] = {}
    for fpath in sorted(p for p in base.rglob("*") if p.is_file()):
        rel = fpath.relative_to(base).as_posix()
        if rel == SEAL_FILENAME or rel.endswith(("-wal", "-shm")):
            continue
        files_map[rel] = hashlib.sha256(fpath.read_bytes()).hexdigest().lower()

    sealed_utc = datetime.now(timezone.utc).isoformat()
    canon = _canonical_digest_bytes(files_map, engagement_id, sealed_utc)
    manifest: Dict[str, Any] = {
        "schema_version": "1.0",
        "engagement_id": engagement_id,
        "sealed_utc": sealed_utc,
        "file_count": len(files_map),
        "manifest_sha256": hashlib.sha256(canon).hexdigest().lower(),
        "files": files_map,
    }
    if hmac_key is not None:
        manifest["manifest_hmac_sha256"] = hmac.new(
            hmac_key.encode("utf-8"), canon, hashlib.sha256
        ).hexdigest().lower()

    seal_path = base / SEAL_FILENAME
    seal_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return seal_path


def verify_sealed_directory(
    out_dir: Path,
    hmac_key: Optional[str] = None,
    require_hmac: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    """Verify every artifact in a sealed engagement directory against SEAL_MANIFEST.json."""
    base = Path(out_dir)
    seal_path = base / SEAL_FILENAME
    if not seal_path.exists():
        return False, {"error": f"{SEAL_FILENAME} not found in {base}"}

    try:
        manifest = json.loads(seal_path.read_text(encoding="utf-8-sig", errors="replace"))
    except ValueError as exc:
        return False, {"verified": False, "error": f"Malformed SEAL_MANIFEST.json: {exc}"}

    files_map = manifest.get("files") or {}
    eng_id = str(manifest.get("engagement_id") or "")
    sealed_utc = str(manifest.get("sealed_utc") or "")
    canon = _canonical_digest_bytes(files_map, eng_id, sealed_utc)

    expected_msha = str(manifest.get("manifest_sha256") or "").lower()
    actual_msha = hashlib.sha256(canon).hexdigest().lower()
    manifest_hash_ok = bool(expected_msha) and hmac.compare_digest(actual_msha, expected_msha)

    has_hmac_sig = bool(manifest.get("manifest_hmac_sha256"))
    hmac_ok = True
    if hmac_key is not None or require_hmac or has_hmac_sig:
        if hmac_key is None:
            hmac_ok = False
        else:
            exp_hmac = str(manifest.get("manifest_hmac_sha256") or "").lower()
            act_hmac = hmac.new(hmac_key.encode("utf-8"), canon, hashlib.sha256).hexdigest().lower()
            hmac_ok = bool(exp_hmac) and hmac.compare_digest(act_hmac, exp_hmac)

    missing: List[str] = []
    modified: List[str] = []
    extra: List[str] = []
    unsafe_paths: List[str] = []

    current_files = {
        p.relative_to(base).as_posix(): p
        for p in base.rglob("*")
        if p.is_file()
        and p.relative_to(base).as_posix() != SEAL_FILENAME
        and not p.name.endswith(("-wal", "-shm"))
    }

    base_resolved = base.resolve()
    for rel, expected_sha in files_map.items():
        if Path(rel).is_absolute() or ".." in Path(rel).parts or not (base_resolved / rel).resolve().is_relative_to(base_resolved):
            unsafe_paths.append(rel)
            continue
        if rel not in current_files:
            missing.append(rel)
            continue
        actual_sha = hashlib.sha256(current_files[rel].read_bytes()).hexdigest().lower()
        if not hmac.compare_digest(actual_sha, str(expected_sha).lower()):
            modified.append(rel)

    for rel in sorted(set(current_files.keys()) - set(files_map.keys())):
        extra.append(rel)

    ok = manifest_hash_ok and hmac_ok and not missing and not modified and not extra and not unsafe_paths
    return ok, {
        "verified": ok,
        "manifest_hash_ok": manifest_hash_ok,
        "hmac_ok": hmac_ok,
        "checked_files": len(files_map),
        "missing_files": missing,
        "modified_files": modified,
        "extra_files": extra,
        "unsafe_paths": unsafe_paths,
    }
