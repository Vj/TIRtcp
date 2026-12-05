from __future__ import annotations

"""
TIRtcp Assessment Workflow & Scheduled Assessment Manager (M37-M38 - v4.4.0)
- Validated workflow state machine: DRAFT -> SCOPED -> IN_PROGRESS -> EVIDENCE_REVIEW -> APPROVED -> ARCHIVED
- RBAC-enforced state transitions with immutable transition history.
- Recurring assessment schedule registry with next-run calculation and Windows Task Scheduler command export.
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.enterprise_manager import check_enterprise_permission
from analyzer.core.tir_database import _connect, init_and_migrate_db

WORKFLOW_TRANSITIONS: Dict[str, set[str]] = {
    "DRAFT": {"SCOPED", "IN_PROGRESS"},
    "SCOPED": {"IN_PROGRESS", "ARCHIVED"},
    "IN_PROGRESS": {"EVIDENCE_REVIEW", "SCOPED"},
    "EVIDENCE_REVIEW": {"APPROVED", "IN_PROGRESS"},
    "APPROVED": {"ARCHIVED", "REOPENED"},
    "REOPENED": {"IN_PROGRESS", "EVIDENCE_REVIEW"},
    "ARCHIVED": {"REOPENED"},
}

CADENCE_DELTA: Dict[str, timedelta] = {
    "hourly": timedelta(hours=1),
    "daily": timedelta(days=1),
    "weekly": timedelta(days=7),
    "monthly": timedelta(days=30),
}


def create_or_get_workflow(
    db_path: Path,
    engagement_id: str,
    client_id: str = "default",
    assigned_assessor: str = "",
) -> Dict[str, Any]:
    init_and_migrate_db(db_path)
    wf_id = f"WF-{engagement_id}"
    now_utc = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        existing = conn.execute("SELECT * FROM assessment_workflows WHERE workflow_id = ?", (wf_id,)).fetchone()
        if existing:
            res = dict(existing)
            res["history"] = json.loads(res.pop("history_json", "[]") or "[]")
            return res
        history = [{"timestamp_utc": now_utc, "state": "DRAFT", "actor": assigned_assessor or "system", "note": "Workflow initialized"}]
        conn.execute(
            """
            INSERT INTO assessment_workflows (
                workflow_id, engagement_id, client_id, state, assigned_assessor, reviewer, updated_utc, history_json
            ) VALUES (?, ?, ?, 'DRAFT', ?, '', ?, ?)
            """,
            (wf_id, engagement_id, client_id, assigned_assessor, now_utc, json.dumps(history)),
        )
        conn.commit()
    return {
        "workflow_id": wf_id,
        "engagement_id": engagement_id,
        "client_id": client_id,
        "state": "DRAFT",
        "assigned_assessor": assigned_assessor,
        "reviewer": "",
        "updated_utc": now_utc,
        "history": history,
    }


def transition_workflow(
    db_path: Path,
    engagement_id: str,
    target_state: str,
    actor: str,
    role: str,
    note: str = "",
    client_id: str = "default",
) -> Dict[str, Any]:
    """Transition an engagement workflow enforcing valid state paths and RBAC permissions."""
    target = target_state.strip().upper()
    req_perm = "report:approve" if target in ("APPROVED", "ARCHIVED") else "workflow:transition"
    if not check_enterprise_permission(role, req_perm):
        raise PermissionError(f"Role {role!r} lacks '{req_perm}' permission to transition workflow to {target}")

    wf = create_or_get_workflow(db_path, engagement_id, client_id=client_id, assigned_assessor=actor)
    curr = wf["state"]
    if target not in WORKFLOW_TRANSITIONS.get(curr, set()):
        raise ValueError(f"Invalid workflow transition: {curr} -> {target}")

    now_utc = datetime.now(timezone.utc).isoformat()
    history = list(wf.get("history") or [])
    history.append({"timestamp_utc": now_utc, "from": curr, "state": target, "actor": actor, "role": role, "note": note})
    reviewer = actor if target == "APPROVED" else wf.get("reviewer", "")

    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE assessment_workflows
            SET state = ?, reviewer = ?, updated_utc = ?, history_json = ?
            WHERE workflow_id = ?
            """,
            (target, reviewer, now_utc, json.dumps(history), wf["workflow_id"]),
        )
        conn.commit()

    return {
        **wf,
        "state": target,
        "reviewer": reviewer,
        "updated_utc": now_utc,
        "history": history,
    }


def list_workflows(db_path: Path, allowed_client_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM assessment_workflows ORDER BY updated_utc DESC").fetchall()
    allowed = set(allowed_client_ids or [])
    out: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        if allowed and item["client_id"] not in allowed:
            continue
        item["history"] = json.loads(item.pop("history_json", "[]") or "[]")
        out.append(item)
    return out


def compute_next_run_utc(cadence: str, from_dt: Optional[datetime] = None) -> str:
    base = from_dt or datetime.now(timezone.utc)
    delta = CADENCE_DELTA.get(cadence.strip().lower(), timedelta(days=7))
    return (base + delta).isoformat()


def create_schedule(
    db_path: Path,
    schedule_id: str,
    engagement_id: str,
    target_specs: List[str],
    client_id: str = "default",
    profile_name: str = "unauth_quick",
    cadence: str = "weekly",
    cron_or_time: str = "02:00",
    next_run_utc: Optional[str] = None,
) -> Dict[str, Any]:
    init_and_migrate_db(db_path)
    cad_low = cadence.strip().lower()
    if cad_low not in CADENCE_DELTA:
        raise ValueError(f"Unsupported cadence '{cadence}'. Choose from {sorted(CADENCE_DELTA)}")
    nxt = next_run_utc or compute_next_run_utc(cad_low)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO scheduled_assessments (
                schedule_id, client_id, engagement_id, profile_name, target_specs_json,
                cadence, cron_or_time, enabled, last_run_utc, next_run_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, '', ?)
            """,
            (schedule_id, client_id, engagement_id, profile_name, json.dumps(target_specs), cad_low, cron_or_time, nxt),
        )
        conn.commit()
    return {
        "schedule_id": schedule_id,
        "client_id": client_id,
        "engagement_id": engagement_id,
        "profile_name": profile_name,
        "target_specs": target_specs,
        "cadence": cad_low,
        "cron_or_time": cron_or_time,
        "enabled": True,
        "next_run_utc": nxt,
    }


def list_schedules(db_path: Path, allowed_client_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM scheduled_assessments ORDER BY schedule_id ASC").fetchall()
    allowed = set(allowed_client_ids or [])
    out: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        if allowed and item["client_id"] not in allowed:
            continue
        item["target_specs"] = json.loads(item.pop("target_specs_json", "[]") or "[]")
        item["enabled"] = bool(item["enabled"])
        out.append(item)
    return out


def get_due_schedules(db_path: Path, now_utc: Optional[datetime] = None) -> List[Dict[str, Any]]:
    ref = now_utc or datetime.now(timezone.utc)
    due: List[Dict[str, Any]] = []
    for s in list_schedules(db_path):
        if not s["enabled"]:
            continue
        try:
            nxt = datetime.fromisoformat(str(s["next_run_utc"]).replace("Z", "+00:00"))
            if nxt.tzinfo is None:
                nxt = nxt.replace(tzinfo=timezone.utc)
            if nxt <= ref:
                due.append(s)
        except ValueError:
            continue
    return due


def build_windows_schtasks_preview(schedule: Dict[str, Any], scope_file: str = "evidence\\scope.txt") -> str:
    """Generate a non-destructive Windows schtasks.exe command preview for recurring execution."""
    specs = " ".join(f"--tirnet-subnet {t}" for t in (schedule.get("target_specs") or []))
    freq = "DAILY" if schedule.get("cadence") == "daily" else "WEEKLY"
    return (
        f'schtasks /Create /SC {freq} /TN "TIRtcp_{schedule["schedule_id"]}" '
        f'/TR "tirtcp.exe --target {scope_file} --tirnet-profile {schedule.get("profile_name", "unauth_quick")} '
        f'{specs} --engagement-id {schedule["engagement_id"]}" /ST {schedule.get("cron_or_time", "02:00")} /F'
    )
