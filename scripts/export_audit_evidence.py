from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

TEXT_EXTS = {".json", ".csv", ".html", ".txt", ".md", ".yaml", ".yml", ".sarif", ".log"}
RAW_SECRET_PATTERNS = [
    re.compile(r"(?i)BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
    re.compile(r"(?i)(?:password|passwd|ntlm_hash)\s*[:=]\s*(?!\[REDACTED)(?!\"?\[REDACTED)(?!None\b)(?!null\b)(?!false\b)(?!true\b)[^\s,}\"']{6,}"),
]


def _scan_for_unredacted_secrets(raw_bytes: bytes) -> List[str]:
    text = raw_bytes.decode("utf-8", errors="ignore")
    hits: List[str] = []
    for idx, pat in enumerate(RAW_SECRET_PATTERNS, 1):
        if pat.search(text):
            hits.append(f"pattern_{idx}")
    return hits


def export_audit_evidence_bundle(
    engagement_id: str,
    source_dirs: List[Path],
    out_zip: Path,
    operator: str = "security-assessor",
    fail_on_secret_leak: bool = True,
) -> Dict[str, Any]:
    """
    Package engagement reports, snapshots, and QA logs into a standalone audit ZIP
    with a SHA-256 CHAIN_OF_CUSTODY.json manifest and pre-export secret leak check.
    """
    files_meta: List[Dict[str, Any]] = []
    leak_warnings: List[Dict[str, Any]] = []
    staged: List[tuple[Path, str, bytes]] = []

    for base in source_dirs:
        bpath = Path(base)
        if not bpath.exists():
            continue
        root_label = bpath.name
        items = [bpath] if bpath.is_file() else sorted(p for p in bpath.rglob("*") if p.is_file())
        for fpath in items:
            raw = fpath.read_bytes()
            arc_name = f"{root_label}/{fpath.name}" if bpath.is_file() else f"{root_label}/{fpath.relative_to(bpath).as_posix()}"
            if fpath.suffix.lower() in TEXT_EXTS:
                leaks = _scan_for_unredacted_secrets(raw)
                if leaks:
                    leak_warnings.append({"artifact": arc_name, "matched_rules": leaks})
            sha = hashlib.sha256(raw).hexdigest().lower()
            files_meta.append({"artifact": arc_name, "size_bytes": len(raw), "sha256": sha})
            staged.append((fpath, arc_name, raw))

    if fail_on_secret_leak and leak_warnings:
        raise ValueError(f"Export blocked: potential unredacted secret(s) detected in {leak_warnings}")

    manifest = {
        "engagement_id": engagement_id,
        "exported_utc": datetime.now(timezone.utc).isoformat(),
        "operator": operator,
        "artifact_count": len(files_meta),
        "secret_leak_warnings": leak_warnings,
        "artifacts": files_meta,
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")

    out_path = Path(out_zip)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for _, arc_name, raw in staged:
            zf.writestr(arc_name, raw)
        zf.writestr("CHAIN_OF_CUSTODY.json", manifest_bytes)

    zip_sha = hashlib.sha256(out_path.read_bytes()).hexdigest().lower()
    sidecar = out_path.with_suffix(out_path.suffix + ".sha256")
    sidecar.write_text(f"{zip_sha}  {out_path.name}\n", encoding="utf-8")

    return {
        "bundle_zip": str(out_path),
        "bundle_sha256": zip_sha,
        "sha256_file": str(sidecar),
        "artifact_count": len(files_meta),
        "secret_leak_warnings": leak_warnings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Export standalone tamper-evident audit evidence bundle.")
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--source", action="append", type=Path, required=True, help="Report/evidence folder or file (repeatable)")
    parser.add_argument("--out", type=Path, required=True, help="Destination ZIP path")
    parser.add_argument("--operator", default="security-assessor")
    parser.add_argument("--allow-warnings", action="store_true", help="Do not block export if secret regex warns")
    args = parser.parse_args()

    try:
        res = export_audit_evidence_bundle(
            engagement_id=args.engagement_id,
            source_dirs=args.source,
            out_zip=args.out,
            operator=args.operator,
            fail_on_secret_leak=not args.allow_warnings,
        )
        print(f"[+] Audit evidence bundle exported: {res['bundle_zip']} ({res['artifact_count']} files)")
        print(f"    SHA-256: {res['bundle_sha256']}")
    except Exception as exc:
        print(f"[!] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
