from __future__ import annotations

"""
TIRtcp Distributed Assessment Support (M39 - v4.4.0)
- Distributed worker registration & heartbeat tracking.
- Deterministic target sharding across registered worker nodes.
- Integrity-verified aggregation of distributed worker finding payloads.
"""

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.core.tir_database import _connect, init_and_migrate_db


def register_worker(
    db_path: Path,
    worker_id: str,
    hostname: str,
    segment: str = "default",
) -> Dict[str, Any]:
    init_and_migrate_db(db_path)
    ts = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO distributed_workers (
                worker_id, hostname, segment, status, registered_utc, last_heartbeat_utc
            ) VALUES (?, ?, ?, 'ONLINE', ?, ?)
            """,
            (worker_id, hostname, segment, ts, ts),
        )
        conn.commit()
    return {"worker_id": worker_id, "hostname": hostname, "segment": segment, "status": "ONLINE", "registered_utc": ts}


def list_workers(db_path: Path) -> List[Dict[str, Any]]:
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM distributed_workers ORDER BY worker_id ASC").fetchall()
    return [dict(r) for r in rows]


def plan_distributed_shards(
    db_path: Path,
    engagement_id: str,
    target_specs: List[str],
    worker_ids: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Split target specifications across active workers and persist task manifests."""
    init_and_migrate_db(db_path)
    workers = worker_ids or [w["worker_id"] for w in list_workers(db_path) if w.get("status") == "ONLINE"]
    if not workers:
        raise ValueError("No ONLINE distributed workers available for sharding")

    buckets: List[List[str]] = [[] for _ in workers]
    for idx, spec in enumerate(target_specs or []):
        buckets[idx % len(workers)].append(spec)

    ts = datetime.now(timezone.utc).isoformat()
    tasks: List[Dict[str, Any]] = []
    with _connect(db_path) as conn:
        for w_idx, wid in enumerate(workers):
            if not buckets[w_idx]:
                continue
            tid = f"TASK-{engagement_id}-{wid}"
            conn.execute(
                """
                INSERT OR REPLACE INTO distributed_tasks (
                    task_id, engagement_id, worker_id, shard_specs_json, state, findings_count, updated_utc
                ) VALUES (?, ?, ?, ?, 'ASSIGNED', 0, ?)
                """,
                (tid, engagement_id, wid, json.dumps(buckets[w_idx]), ts),
            )
            tasks.append({
                "task_id": tid,
                "engagement_id": engagement_id,
                "worker_id": wid,
                "shard_specs": buckets[w_idx],
                "state": "ASSIGNED",
                "updated_utc": ts,
            })
        conn.commit()
    return tasks


def list_distributed_tasks(db_path: Path, engagement_id: Optional[str] = None) -> List[Dict[str, Any]]:
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        if engagement_id:
            rows = conn.execute("SELECT * FROM distributed_tasks WHERE engagement_id = ? ORDER BY task_id ASC", (engagement_id,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM distributed_tasks ORDER BY task_id ASC").fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        item["shard_specs"] = json.loads(item.pop("shard_specs_json", "[]") or "[]")
        out.append(item)
    return out


def _status_enum(val: str) -> FindingStatus:
    for st in FindingStatus:
        if st.value.lower() == str(val or "").strip().lower():
            return st
    return FindingStatus.OBSERVATION


def _sev_enum(val: str) -> Severity:
    for sv in Severity:
        if sv.value.lower() == str(val or "").strip().lower():
            return sv
    return Severity.INFO


def _conf_enum(val: str) -> Confidence:
    for cf in Confidence:
        if cf.value.lower() == str(val or "").strip().lower():
            return cf
    return Confidence.MEDIUM


def merge_worker_results(
    worker_result_paths: List[Path],
    db_path: Optional[Path] = None,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Aggregate JSON finding bundles produced by distributed workers, verifying optional
    payload_sha256 integrity and preserving worker provenance.
    """
    merged: List[Finding] = []
    seen_keys: set[tuple[str, str, str]] = set()
    worker_summaries: List[Dict[str, Any]] = []
    ts = datetime.now(timezone.utc).isoformat()

    for wp in worker_result_paths or []:
        p = Path(wp)
        if not p.exists():
            continue
        raw = json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
        worker_id = str(raw.get("worker_id") or p.stem)
        task_id = str(raw.get("task_id") or "")
        items = raw.get("findings") or []

        expected_sha = str(raw.get("findings_sha256") or "").strip().lower()
        if expected_sha:
            actual_sha = hashlib.sha256(
                json.dumps(items, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
            ).hexdigest().lower()
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise ValueError(f"Integrity check failed for distributed worker bundle '{p.name}'")

        added = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("check_id") or item.get("finding_id") or "TIRNET-DIST-001")
            asset = str(item.get("affected_asset") or item.get("asset_details") or worker_id)
            st = _status_enum(str(item.get("status") or "Observation"))
            dedup_key = (cid, asset.lower(), st.value)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            ev = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
            ev["distributed_worker"] = worker_id
            ev.setdefault("detection_methods", [])
            if f"worker:{worker_id}" not in ev["detection_methods"]:
                ev["detection_methods"].append(f"worker:{worker_id}")
            merged.append(
                Finding(
                    check_id=cid,
                    title=str(item.get("title") or item.get("finding_title") or cid),
                    category=str(item.get("category") or "Distributed Assessment"),
                    status=st,
                    severity=_sev_enum(str(item.get("severity") or "Info")),
                    confidence=_conf_enum(str(item.get("confidence") or "Medium")),
                    affected_asset=asset,
                    summary=str(item.get("summary") or item.get("observation") or ""),
                    evidence=ev,
                    remediation=str(item.get("remediation") or item.get("recommendation") or ""),
                )
            )
            added += 1

        worker_summaries.append({"worker_id": worker_id, "task_id": task_id, "findings_merged": added})
        if db_path and task_id:
            init_and_migrate_db(db_path)
            with _connect(db_path) as conn:
                conn.execute(
                    "UPDATE distributed_tasks SET state = 'COMPLETED', findings_count = ?, updated_utc = ? WHERE task_id = ?",
                    (added, ts, task_id),
                )
                conn.commit()

    return merged, {
        "workers_aggregated": len(worker_summaries),
        "total_merged_findings": len(merged),
        "workers": worker_summaries,
    }
