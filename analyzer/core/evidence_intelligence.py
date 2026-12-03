from __future__ import annotations

"""
TIRtcp Evidence Intelligence Engine (M22 - v4.2.0)
- Centralized content-addressed evidence repository (SHA-256).
- Evidence provenance tracking (module, collector, mode, source artifact, operator).
- Finding-to-evidence mapping across canonical fingerprints.
- Timestamped assessment evidence with tamper verification.
- Self-contained JSON & ZIP evidence bundle export.
"""

import hashlib
import hmac
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Finding

VOLATILE_EVIDENCE_KEYS = {"evidence_refs", "advanced_risk", "remediation_state"}


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().lower()


def _extract_raw_evidence(finding: Finding) -> Dict[str, Any]:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    return {k: v for k, v in ev.items() if k not in VOLATILE_EVIDENCE_KEYS}


class EvidenceRepository:
    """Content-addressed centralized evidence store with provenance and integrity verification."""

    def __init__(self, repo_dir: Path) -> None:
        self.repo_dir = Path(repo_dir)
        self.objects_dir = self.repo_dir / "objects"
        self.index_path = self.repo_dir / "evidence_index.json"
        self.repo_dir.mkdir(parents=True, exist_ok=True)
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.index: Dict[str, Any] = self._load_index()

    def _load_index(self) -> Dict[str, Any]:
        if self.index_path.exists():
            try:
                loaded = json.loads(self.index_path.read_text(encoding="utf-8-sig", errors="replace"))
                if isinstance(loaded, dict):
                    loaded.setdefault("evidence_items", {})
                    loaded.setdefault("finding_mappings", {})
                    return loaded
            except (OSError, ValueError):
                pass
        return {
            "schema_version": "1.0",
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "evidence_items": {},
            "finding_mappings": {},
        }

    def save_index(self) -> Path:
        self.index["updated_utc"] = datetime.now(timezone.utc).isoformat()
        self.index_path.write_text(json.dumps(self.index, indent=2, default=str), encoding="utf-8")
        return self.index_path

    def store_evidence_payload(
        self,
        payload: Any,
        provenance: Dict[str, Any],
        collected_utc: Optional[str] = None,
        media_type: str = "application/json",
        summary: str = "",
    ) -> Dict[str, Any]:
        raw_bytes = _canonical_json_bytes(payload) if media_type == "application/json" else str(payload).encode("utf-8")
        sha = _sha256_bytes(raw_bytes)
        ev_id = f"EV-{sha[:12]}"
        ts = collected_utc or datetime.now(timezone.utc).isoformat()

        shard = self.objects_dir / sha[:2]
        shard.mkdir(parents=True, exist_ok=True)
        obj_file = shard / f"{sha}.json"
        rel_path = obj_file.relative_to(self.repo_dir).as_posix()

        envelope = {
            "evidence_id": ev_id,
            "sha256": sha,
            "media_type": media_type,
            "collected_utc": ts,
            "provenance": provenance,
            "payload": payload,
        }
        if not obj_file.exists():
            obj_file.write_bytes(_canonical_json_bytes(payload))

        record = {
            "evidence_id": ev_id,
            "sha256": sha,
            "media_type": media_type,
            "size_bytes": len(raw_bytes),
            "collected_utc": ts,
            "provenance": provenance,
            "storage_relpath": rel_path,
            "summary": summary[:200],
        }
        self.index["evidence_items"][ev_id] = record
        return {**record, "envelope": envelope}

    def register_source_artifact(
        self,
        artifact_path: Path,
        provenance: Dict[str, Any],
        collected_utc: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        p = Path(artifact_path)
        if not p.exists() or not p.is_file():
            return None
        raw = p.read_bytes()
        sha = _sha256_bytes(raw)
        ev_id = f"EV-{sha[:12]}"
        ts = collected_utc or datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat()

        shard = self.objects_dir / sha[:2]
        shard.mkdir(parents=True, exist_ok=True)
        obj_file = shard / f"{sha}.bin"
        if not obj_file.exists():
            obj_file.write_bytes(raw)
        rel_path = obj_file.relative_to(self.repo_dir).as_posix()

        record = {
            "evidence_id": ev_id,
            "sha256": sha,
            "media_type": "application/octet-stream",
            "size_bytes": len(raw),
            "collected_utc": ts,
            "provenance": {**provenance, "source_file": str(p), "filename": p.name},
            "storage_relpath": rel_path,
            "summary": f"Source artifact: {p.name}",
        }
        self.index["evidence_items"][ev_id] = record
        return record

    def link_finding(self, finding: Finding, evidence_record: Dict[str, Any]) -> None:
        fp_key = f"{finding.check_id}::{finding.affected_asset}"
        mappings = self.index["finding_mappings"].setdefault(fp_key, {
            "check_id": finding.check_id,
            "affected_asset": finding.affected_asset,
            "fingerprint": finding.fingerprint,
            "evidence_ids": [],
        })
        ev_id = evidence_record["evidence_id"]
        if ev_id not in mappings["evidence_ids"]:
            mappings["evidence_ids"].append(ev_id)

        if not isinstance(finding.evidence, dict):
            finding.evidence = {}
        refs = finding.evidence.setdefault("evidence_refs", [])
        if not any(r.get("evidence_id") == ev_id for r in refs if isinstance(r, dict)):
            refs.append({
                "evidence_id": ev_id,
                "sha256": evidence_record["sha256"],
                "collected_utc": evidence_record["collected_utc"],
                "provenance": evidence_record["provenance"],
            })

    def ingest_findings_evidence(
        self,
        findings: List[Finding],
        engagement_id: str,
        assessment_mode: str,
        source_artifacts: Optional[List[Tuple[str, Path]]] = None,
        operator: str = "tirtcp",
    ) -> Dict[str, Any]:
        """Ingest all finding evidence payloads and source artifacts into the central repository."""
        artifact_records: List[Tuple[str, Dict[str, Any]]] = []
        for scope_tag, path in source_artifacts or []:
            rec = self.register_source_artifact(
                path,
                provenance={
                    "engagement_id": engagement_id,
                    "assessment_mode": assessment_mode,
                    "source_module": scope_tag,
                    "collector": "external_artifact",
                    "operator": operator,
                },
            )
            if rec:
                artifact_records.append((scope_tag, rec))

        ingested_count = 0
        for f in findings or []:
            raw_ev = _extract_raw_evidence(f)
            collected_ts = (
                raw_ev.get("evidence_timestamp_utc")
                or raw_ev.get("collected_utc")
                or f.timestamp_utc
                or datetime.now(timezone.utc).isoformat()
            )
            prov = {
                "engagement_id": engagement_id,
                "assessment_mode": assessment_mode,
                "source_module": f.category,
                "collector": str(raw_ev.get("collector") or raw_ev.get("detection_method") or "tirtcp_module"),
                "source_asset": f.affected_asset,
                "operator": operator,
            }
            rec = self.store_evidence_payload(
                payload={"check_id": f.check_id, "affected_asset": f.affected_asset, "evidence": raw_ev},
                provenance=prov,
                collected_utc=str(collected_ts),
                summary=f"{f.check_id} on {f.affected_asset}",
            )
            self.link_finding(f, rec)
            ingested_count += 1

            for scope_tag, art_rec in artifact_records:
                if scope_tag == "all" or str(f.check_id).upper().startswith(scope_tag.upper()):
                    self.link_finding(f, art_rec)

        self.save_index()
        return {
            "repo_dir": str(self.repo_dir),
            "index_path": str(self.index_path),
            "total_evidence_items": len(self.index["evidence_items"]),
            "findings_mapped": len(self.index["finding_mappings"]),
            "ingested_this_run": ingested_count,
            "source_artifacts_registered": len(artifact_records),
        }

    def verify_repository_integrity(self) -> Tuple[bool, Dict[str, Any]]:
        """Verify SHA-256 digests of every stored evidence object in the repository."""
        items = self.index.get("evidence_items") or {}
        verified = 0
        missing: List[str] = []
        tampered: List[str] = []

        for ev_id, meta in items.items():
            rel = meta.get("storage_relpath") or ""
            expected = str(meta.get("sha256") or "").lower()
            fpath = self.repo_dir / rel
            if not rel or not fpath.exists():
                missing.append(ev_id)
                continue
            actual = _sha256_bytes(fpath.read_bytes())
            if not hmac.compare_digest(actual, expected):
                tampered.append(ev_id)
            else:
                verified += 1

        ok = not missing and not tampered
        return ok, {
            "integrity_ok": ok,
            "total_items": len(items),
            "verified_count": verified,
            "missing_items": missing,
            "tampered_items": tampered,
        }

    def export_evidence_bundle(
        self,
        out_json: Path,
        zip_path: Optional[Path] = None,
        engagement_id: str = "",
    ) -> Dict[str, Any]:
        """Export centralized evidence manifest, provenance, hashes, and mappings (JSON + optional ZIP)."""
        ok, integrity = self.verify_repository_integrity()
        bundle = {
            "schema_version": "1.0",
            "exported_utc": datetime.now(timezone.utc).isoformat(),
            "engagement_id": engagement_id,
            "integrity_verification": integrity,
            "evidence_items": self.index.get("evidence_items") or {},
            "finding_mappings": self.index.get("finding_mappings") or {},
        }
        out_p = Path(out_json)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(bundle, indent=2, default=str), encoding="utf-8")

        result: Dict[str, Any] = {
            "bundle_json": str(out_p),
            "integrity_ok": ok,
            "total_evidence_items": len(bundle["evidence_items"]),
            "findings_mapped": len(bundle["finding_mappings"]),
        }

        if zip_path is not None:
            zp = Path(zip_path)
            zp.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("EVIDENCE_MANIFEST.json", json.dumps(bundle, indent=2, default=str))
                for meta in (self.index.get("evidence_items") or {}).values():
                    rel = meta.get("storage_relpath") or ""
                    src = self.repo_dir / rel
                    if rel and src.exists():
                        zf.write(src, arcname=rel)
            result["bundle_zip"] = str(zp)
            result["bundle_zip_sha256"] = _sha256_bytes(zp.read_bytes())

        return result
