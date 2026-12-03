from __future__ import annotations

import html
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Finding

MIGRATIONS: List[tuple[int, str, str]] = [
    (
        1,
        "initial_engagements_assets_findings",
        """
        CREATE TABLE IF NOT EXISTS engagements (
            run_id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id TEXT NOT NULL,
            timestamp_utc TEXT NOT NULL,
            scope TEXT NOT NULL,
            assessment_mode TEXT NOT NULL,
            score INTEGER NOT NULL,
            rating TEXT NOT NULL,
            total_fail INTEGER NOT NULL,
            total_pass INTEGER NOT NULL,
            total_observation INTEGER NOT NULL,
            critical_count INTEGER NOT NULL,
            high_count INTEGER NOT NULL,
            medium_count INTEGER NOT NULL,
            low_count INTEGER NOT NULL,
            hosts_discovered INTEGER NOT NULL DEFAULT 0,
            ai_triage_mode TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS assets (
            asset_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            ip TEXT,
            hostname TEXT,
            os_guess TEXT,
            role TEXT,
            criticality TEXT,
            open_ports_json TEXT,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS findings (
            finding_row_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            check_id TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            affected_asset TEXT NOT NULL,
            summary TEXT NOT NULL,
            remediation TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
        CREATE INDEX IF NOT EXISTS idx_findings_check_asset ON findings(check_id, affected_asset);
        """,
    ),
    (
        2,
        "compliance_summary_and_audit_events",
        """
        CREATE TABLE IF NOT EXISTS compliance_summary (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            framework TEXT NOT NULL,
            control_ref TEXT NOT NULL,
            fail_count INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER,
            timestamp_utc TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_compliance_run ON compliance_summary(run_id);
        """,
    ),
    (
        3,
        "v420_m21_m25_intelligence_tables",
        """
        CREATE TABLE IF NOT EXISTS finding_validation_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            check_id TEXT NOT NULL,
            affected_asset TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            classification TEXT NOT NULL,
            method_count INTEGER NOT NULL DEFAULT 0,
            independent_methods_json TEXT NOT NULL,
            conflict_detected INTEGER NOT NULL DEFAULT 0,
            is_stale INTEGER NOT NULL DEFAULT 0,
            evidence_age_days REAL,
            validated_utc TEXT NOT NULL,
            rationale TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS evidence_repository (
            evidence_id TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            media_type TEXT NOT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            collected_utc TEXT NOT NULL,
            provenance_json TEXT NOT NULL,
            storage_relpath TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS finding_evidence_map (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            check_id TEXT NOT NULL,
            affected_asset TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            evidence_id TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            linked_utc TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS finding_suppressions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER,
            check_id TEXT NOT NULL,
            affected_asset TEXT NOT NULL,
            decision TEXT NOT NULL,
            status TEXT NOT NULL,
            assessor TEXT,
            justification TEXT,
            validated_utc TEXT,
            expires_utc TEXT
        );
        CREATE TABLE IF NOT EXISTS finding_lifecycle (
            finding_key TEXT PRIMARY KEY,
            check_id TEXT NOT NULL,
            affected_asset TEXT NOT NULL,
            current_state TEXT NOT NULL,
            last_run_id INTEGER NOT NULL,
            last_status TEXT NOT NULL,
            reopen_count INTEGER NOT NULL DEFAULT 0,
            updated_utc TEXT NOT NULL,
            detail_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS remediation_tracking (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            check_id TEXT NOT NULL,
            affected_asset TEXT NOT NULL,
            remediation_status TEXT NOT NULL,
            before_risk REAL NOT NULL DEFAULT 0.0,
            after_risk REAL NOT NULL DEFAULT 0.0,
            verified_utc TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_val_hist_run ON finding_validation_history(run_id);
        CREATE INDEX IF NOT EXISTS idx_val_hist_key ON finding_validation_history(check_id, affected_asset);
        CREATE INDEX IF NOT EXISTS idx_ev_map_run ON finding_evidence_map(run_id);
        CREATE INDEX IF NOT EXISTS idx_rem_track_run ON remediation_tracking(run_id);
        """,
    ),
]


def _connect(db_path: Path) -> sqlite3.Connection:
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_and_migrate_db(db_path: Path) -> int:
    """Initialize SQLite store and apply pending versioned schema migrations idempotently."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_utc TEXT NOT NULL
            );
            """
        )
        applied = {
            int(row["version"])
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        now_utc = datetime.now(timezone.utc).isoformat()
        for ver, name, ddl in MIGRATIONS:
            if ver in applied:
                continue
            conn.executescript(ddl)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_utc) VALUES (?, ?, ?)",
                (ver, name, now_utc),
            )
            applied.add(ver)
        conn.commit()
        return max(applied) if applied else 0


def record_assessment_run(
    db_path: Path,
    engagement_id: str,
    scope: str,
    assessment_mode: str,
    score_info: Dict[str, Any],
    assets: List[Dict[str, Any]],
    findings: List[Finding],
    ai_triage: Optional[Dict[str, Any]] = None,
) -> int:
    """Persist an engagement run, discovered assets, findings, and compliance control hits."""
    init_and_migrate_db(db_path)
    ts = datetime.now(timezone.utc).isoformat()
    sev = score_info.get("fail_by_severity") or {}
    ai_mode = str((ai_triage or {}).get("mode") or "")

    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO engagements (
                engagement_id, timestamp_utc, scope, assessment_mode, score, rating,
                total_fail, total_pass, total_observation,
                critical_count, high_count, medium_count, low_count,
                hosts_discovered, ai_triage_mode
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement_id,
                ts,
                scope,
                assessment_mode,
                int(score_info.get("score", 0)),
                str(score_info.get("rating", "Unknown")),
                int(score_info.get("total_fail", 0)),
                int(score_info.get("total_pass", 0)),
                int(score_info.get("total_observation", 0)),
                int(sev.get("critical", 0)),
                int(sev.get("high", 0)),
                int(sev.get("medium", 0)),
                int(sev.get("low", 0)),
                len([a for a in (assets or []) if a.get("reachable", True)]),
                ai_mode,
            ),
        )
        run_id = int(cur.lastrowid)

        for a in assets or []:
            conn.execute(
                """
                INSERT INTO assets (run_id, ip, hostname, os_guess, role, criticality, open_ports_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(a.get("ip", "")),
                    str(a.get("hostname", "")),
                    str(a.get("os_guess", "")),
                    str(a.get("role", "")),
                    str(a.get("criticality", "")),
                    json.dumps(a.get("open_ports") or []),
                ),
            )

        fw_counter: Dict[tuple[str, str], int] = {}
        for f in findings or []:
            st_val = str(getattr(f.status, "value", f.status))
            sev_val = str(getattr(f.severity, "value", f.severity))
            ev = f.evidence if isinstance(f.evidence, dict) else {}
            conn.execute(
                """
                INSERT INTO findings (
                    run_id, check_id, title, category, status, severity,
                    affected_asset, summary, remediation, evidence_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(f.check_id),
                    str(f.title),
                    str(f.category),
                    st_val,
                    sev_val,
                    str(f.affected_asset),
                    str(f.summary),
                    str(f.remediation or ""),
                    json.dumps(ev, default=str, separators=(",", ":")),
                ),
            )
            if st_val.strip().lower() == "fail":
                fw_map = ev.get("compliance_frameworks") or {}
                if isinstance(fw_map, dict):
                    for fw_name, ctrls in fw_map.items():
                        for ctrl in (ctrls or []):
                            key = (str(fw_name), str(ctrl))
                            fw_counter[key] = fw_counter.get(key, 0) + 1

        for (fw_name, ctrl), cnt in sorted(fw_counter.items()):
            conn.execute(
                "INSERT INTO compliance_summary (run_id, framework, control_ref, fail_count) VALUES (?, ?, ?, ?)",
                (run_id, fw_name, ctrl, cnt),
            )

        conn.execute(
            "INSERT INTO audit_events (run_id, timestamp_utc, event_type, detail) VALUES (?, ?, ?, ?)",
            (run_id, ts, "run_recorded", f"Recorded {len(findings or [])} findings for {engagement_id}"),
        )
        conn.commit()
        return run_id


def get_historical_trend(db_path: Path, limit: int = 20) -> List[Dict[str, Any]]:
    """Return chronological engagement posture trend rows."""
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT run_id, engagement_id, timestamp_utc, assessment_mode, score, rating,
                   total_fail, critical_count, high_count, medium_count, low_count, hosts_discovered
            FROM engagements
            ORDER BY run_id DESC
            LIMIT ?
            """,
            (max(1, int(limit)),),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]


def compare_latest_runs(
    db_path: Path,
    current_run_id: int,
    previous_run_id: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Compare a recorded run against the prior run in SQLite to track remediation velocity."""
    if not Path(db_path).exists():
        return None
    with _connect(db_path) as conn:
        curr = conn.execute("SELECT * FROM engagements WHERE run_id = ?", (current_run_id,)).fetchone()
        if not curr:
            return None
        if previous_run_id is None:
            prev = conn.execute(
                "SELECT * FROM engagements WHERE run_id < ? ORDER BY run_id DESC LIMIT 1",
                (current_run_id,),
            ).fetchone()
        else:
            prev = conn.execute("SELECT * FROM engagements WHERE run_id = ?", (previous_run_id,)).fetchone()
        if not prev:
            return None

        prev_fails = {
            f"{r['check_id']}::{r['affected_asset']}"
            for r in conn.execute(
                "SELECT check_id, affected_asset FROM findings WHERE run_id = ? AND lower(status) = 'fail'",
                (prev["run_id"],),
            ).fetchall()
        }
        curr_fails = {
            f"{r['check_id']}::{r['affected_asset']}"
            for r in conn.execute(
                "SELECT check_id, affected_asset FROM findings WHERE run_id = ? AND lower(status) = 'fail'",
                (curr["run_id"],),
            ).fetchall()
        }

    resolved = sorted(prev_fails - curr_fails)
    persistent = sorted(prev_fails & curr_fails)
    new_fails = sorted(curr_fails - prev_fails)
    return {
        "previous_run_id": int(prev["run_id"]),
        "current_run_id": int(curr["run_id"]),
        "previous_engagement_id": str(prev["engagement_id"]),
        "current_engagement_id": str(curr["engagement_id"]),
        "previous_score": int(prev["score"]),
        "current_score": int(curr["score"]),
        "score_delta": int(curr["score"]) - int(prev["score"]),
        "resolved_count": len(resolved),
        "persistent_count": len(persistent),
        "new_count": len(new_fails),
        "resolved_findings": resolved[:50],
        "persistent_findings": persistent[:50],
        "new_findings": new_fails[:50],
    }


def _render_score_trend_svg(rows: List[Dict[str, Any]]) -> str:
    if not rows:
        return ""
    w, h = 760, 210
    pad_l, pad_r, pad_t, pad_b = 46, 24, 24, 38
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    pts = []
    circles = []
    labels = []
    denom = max(1, len(rows) - 1)
    for i, r in enumerate(rows):
        x = pad_l + (plot_w * i / denom if len(rows) > 1 else plot_w / 2)
        sc = max(0, min(100, int(r.get("score", 0))))
        y = pad_t + plot_h * (1.0 - sc / 100.0)
        pts.append(f"{x:.1f},{y:.1f}")
        lbl = html.escape(str(r.get("engagement_id", f"Run {r.get('run_id')}"))[:18])
        circles.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="#2563eb"/>'
            f'<text x="{x:.1f}" y="{max(14, y - 10):.1f}" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">{sc}</text>'
        )
        labels.append(
            f'<text x="{x:.1f}" y="{h - 12}" text-anchor="middle" font-size="10" fill="#475569">{lbl}</text>'
        )

    poly = f'<polyline fill="none" stroke="#2563eb" stroke-width="2.5" points="{" ".join(pts)}"/>' if len(pts) > 1 else ""
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'style="width:100%;max-width:{w}px;height:auto;background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;">'
        f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + plot_h}" stroke="#94a3b8"/>'
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{w - pad_r}" y2="{pad_t + plot_h}" stroke="#94a3b8"/>'
        f'<text x="10" y="{pad_t + 5}" font-size="10" fill="#64748b">100</text>'
        f'<text x="16" y="{pad_t + plot_h / 2 + 4:.0f}" font-size="10" fill="#64748b">50</text>'
        f'<text x="22" y="{pad_t + plot_h + 4}" font-size="10" fill="#64748b">0</text>'
        + poly
        + "".join(circles)
        + "".join(labels)
        + "</svg>"
    )


def export_trend_dashboard_html(db_path: Path, out_html: Path, limit: int = 20) -> Path:
    """Export a self-contained offline historical posture & remediation trend dashboard."""
    rows = get_historical_trend(db_path, limit=limit)
    latest_delta = compare_latest_runs(db_path, int(rows[-1]["run_id"])) if len(rows) >= 2 else None
    svg = _render_score_trend_svg(rows)

    with _connect(db_path) as conn:
        top_persistent = conn.execute(
            """
            SELECT check_id, title, severity, COUNT(*) AS occurrences
            FROM findings
            WHERE lower(status) = 'fail'
            GROUP BY check_id, title, severity
            ORDER BY occurrences DESC, check_id ASC
            LIMIT 12
            """
        ).fetchall()

    run_rows_html = "".join(
        f"<tr><td>#{r['run_id']}</td><td>{html.escape(str(r['engagement_id']))}</td>"
        f"<td>{html.escape(str(r['timestamp_utc'])[:19])}</td><td>{html.escape(str(r['assessment_mode']))}</td>"
        f"<td><b>{r['score']}/100</b> ({html.escape(str(r['rating']))})</td>"
        f"<td>{r['critical_count']}</td><td>{r['high_count']}</td><td>{r['medium_count']}</td><td>{r['total_fail']}</td></tr>"
        for r in reversed(rows)
    ) or "<tr><td colspan='9'>No assessment runs recorded yet.</td></tr>"

    pers_html = "".join(
        f"<tr><td>{html.escape(str(p['check_id']))}</td><td>{html.escape(str(p['severity']))}</td>"
        f"<td>{html.escape(str(p['title']))}</td><td>{p['occurrences']}</td></tr>"
        for p in top_persistent
    ) or "<tr><td colspan='4'>No recurring failures recorded.</td></tr>"

    delta_banner = ""
    if latest_delta:
        sign = "+" if latest_delta["score_delta"] >= 0 else ""
        delta_banner = (
            "<div style='border:1px solid #cbd5e1;border-radius:8px;padding:12px;margin:12px 0;background:#f8fafc;'>"
            f"<b>Latest Run Delta ({html.escape(latest_delta['previous_engagement_id'])} -&gt; {html.escape(latest_delta['current_engagement_id'])}):</b> "
            f"Score Change: <b>{sign}{latest_delta['score_delta']}</b> | "
            f"Resolved: <b>{latest_delta['resolved_count']}</b> | "
            f"Persistent: <b>{latest_delta['persistent_count']}</b> | "
            f"New: <b>{latest_delta['new_count']}</b></div>"
        )

    doc = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>TIRnet / TIRad Historical Posture Dashboard</title>"
        "<style>body{font-family:'Segoe UI',Arial,sans-serif;color:#0f172a;margin:28px;font-size:13px;}"
        "h1{font-size:21px;border-bottom:2px solid #1e293b;padding-bottom:6px;}"
        "h2{font-size:16px;margin-top:22px;border-left:4px solid #2563eb;padding-left:8px;}"
        "table{border-collapse:collapse;width:100%;margin:10px 0;font-size:12px;}"
        "th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;}th{background:#f1f5f9;}</style></head><body>"
        "<h1>TIRnet / TIRad — Historical Security Posture &amp; Remediation Trend Dashboard</h1>"
        f"{delta_banner}"
        f"<h2>Security Score Trend (Last {len(rows)} Runs)</h2>{svg}"
        "<h2>Assessment History</h2>"
        "<table><tr><th>Run</th><th>Engagement ID</th><th>Timestamp (UTC)</th><th>Mode</th><th>Score</th>"
        "<th>Crit</th><th>High</th><th>Med</th><th>Total Fail</th></tr>"
        f"{run_rows_html}</table>"
        "<h2>Most Frequent Recurring Weaknesses</h2>"
        "<table><tr><th>Check ID</th><th>Severity</th><th>Title</th><th>Occurrences</th></tr>"
        f"{pers_html}</table></body></html>"
    )
    out_p = Path(out_html)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(doc, encoding="utf-8")
    return out_p


def get_prior_finding_lifecycle(db_path: Path) -> Dict[str, Dict[str, Any]]:
    """Load persisted finding lifecycle states from SQLite for automatic reopen tracking."""
    if not Path(db_path).exists():
        return {}
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT finding_key, check_id, affected_asset, current_state, last_run_id, last_status, reopen_count, updated_utc FROM finding_lifecycle"
        ).fetchall()
    return {
        str(r["finding_key"]): {
            "check_id": str(r["check_id"]),
            "affected_asset": str(r["affected_asset"]),
            "state": str(r["current_state"]),
            "last_run_id": int(r["last_run_id"]),
            "last_status": str(r["last_status"]),
            "reopen_count": int(r["reopen_count"]),
            "updated_utc": str(r["updated_utc"]),
        }
        for r in rows
    }


def get_prior_validation_history(db_path: Path, limit_per_key: int = 10) -> Dict[str, List[Dict[str, Any]]]:
    """Load historical validation classifications per check_id::affected_asset."""
    if not Path(db_path).exists():
        return {}
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT check_id, affected_asset, classification, method_count,
                   independent_methods_json, conflict_detected, is_stale,
                   evidence_age_days, validated_utc, rationale
            FROM finding_validation_history
            ORDER BY id ASC
            """
        ).fetchall()
    out: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        key = f"{r['check_id']}::{r['affected_asset']}"
        try:
            methods = json.loads(r["independent_methods_json"] or "[]")
        except ValueError:
            methods = []
        bucket = out.setdefault(key, [])
        bucket.append({
            "validated_utc": str(r["validated_utc"]),
            "classification": str(r["classification"]),
            "method_count": int(r["method_count"]),
            "independent_methods": methods,
            "conflict_detected": bool(r["conflict_detected"]),
            "is_stale": bool(r["is_stale"]),
            "evidence_age_days": r["evidence_age_days"],
            "rationale": str(r["rationale"]),
        })
        if len(bucket) > limit_per_key:
            del bucket[0 : len(bucket) - limit_per_key]
    return out


def get_latest_run_findings_for_remediation(db_path: Path) -> List[Dict[str, Any]]:
    """Return findings from the most recent recorded run in SQLite for automatic M25 verification."""
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        latest = conn.execute("SELECT run_id FROM engagements ORDER BY run_id DESC LIMIT 1").fetchone()
        if not latest:
            return []
        rows = conn.execute(
            """
            SELECT check_id, title, category, status, severity, affected_asset, summary, remediation, evidence_json
            FROM findings WHERE run_id = ?
            """,
            (int(latest["run_id"]),),
        ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        try:
            item["evidence"] = json.loads(item.pop("evidence_json", "{}") or "{}")
        except ValueError:
            item["evidence"] = {}
        out.append(item)
    return out


def record_v420_intelligence(
    db_path: Path,
    run_id: int,
    findings: List[Finding],
    validation_summary: Optional[Dict[str, Any]] = None,
    evidence_index: Optional[Dict[str, Any]] = None,
    fp_stats: Optional[Dict[str, Any]] = None,
    remediation_summary: Optional[Dict[str, Any]] = None,
) -> None:
    """Persist M21 validation history, M22 evidence provenance, M23 lifecycle/suppressions, and M25 remediation rows."""
    init_and_migrate_db(db_path)
    now_utc = datetime.now(timezone.utc).isoformat()

    with _connect(db_path) as conn:
        # 1. M21 validation history
        for rec in (validation_summary or {}).get("records") or []:
            conn.execute(
                """
                INSERT INTO finding_validation_history (
                    run_id, check_id, affected_asset, fingerprint, classification,
                    method_count, independent_methods_json, conflict_detected, is_stale,
                    evidence_age_days, validated_utc, rationale
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(rec.get("check_id") or ""),
                    str(rec.get("affected_asset") or ""),
                    str(rec.get("fingerprint") or ""),
                    str(rec.get("classification") or "potential"),
                    int(rec.get("method_count") or 0),
                    json.dumps(rec.get("independent_methods") or []),
                    1 if rec.get("conflict_detected") else 0,
                    1 if rec.get("is_stale") else 0,
                    rec.get("evidence_age_days"),
                    str(rec.get("validated_utc") or now_utc),
                    str(rec.get("rationale") or "")[:500],
                ),
            )

        # 2. M22 evidence repository & mappings
        for ev_id, meta in ((evidence_index or {}).get("evidence_items") or {}).items():
            conn.execute(
                """
                INSERT OR REPLACE INTO evidence_repository (
                    evidence_id, sha256, media_type, size_bytes, collected_utc,
                    provenance_json, storage_relpath, summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(ev_id),
                    str(meta.get("sha256") or ""),
                    str(meta.get("media_type") or "application/json"),
                    int(meta.get("size_bytes") or 0),
                    str(meta.get("collected_utc") or now_utc),
                    json.dumps(meta.get("provenance") or {}, default=str),
                    str(meta.get("storage_relpath") or ""),
                    str(meta.get("summary") or "")[:300],
                ),
            )

        for f in findings or []:
            ev = f.evidence if isinstance(f.evidence, dict) else {}
            for ref in ev.get("evidence_refs") or []:
                if isinstance(ref, dict) and ref.get("evidence_id"):
                    conn.execute(
                        """
                        INSERT INTO finding_evidence_map (
                            run_id, check_id, affected_asset, fingerprint, evidence_id, sha256, linked_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            run_id,
                            str(f.check_id),
                            str(f.affected_asset),
                            str(f.fingerprint),
                            str(ref["evidence_id"]),
                            str(ref.get("sha256") or ""),
                            str(ref.get("collected_utc") or now_utc),
                        ),
                    )

        # 3. M23 suppressions & finding lifecycle
        for srec in (fp_stats or {}).get("suppression_records") or []:
            conn.execute(
                """
                INSERT INTO finding_suppressions (
                    run_id, check_id, affected_asset, decision, status,
                    assessor, justification, validated_utc, expires_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(srec.get("check_id") or ""),
                    str(srec.get("affected_asset") or ""),
                    str(srec.get("decision") or ""),
                    str(srec.get("status") or ""),
                    srec.get("assessor"),
                    srec.get("justification") or srec.get("reason"),
                    srec.get("validated_utc"),
                    srec.get("expires_utc"),
                ),
            )

        existing_lc = {
            str(r["finding_key"]): dict(r)
            for r in conn.execute("SELECT finding_key, current_state, reopen_count FROM finding_lifecycle").fetchall()
        }
        seen_keys: set[str] = set()
        for f in findings or []:
            ev = f.evidence if isinstance(f.evidence, dict) else {}
            key = f"{f.check_id}::{f.affected_asset}"
            seen_keys.add(key)
            st_val = str(getattr(f.status, "value", f.status))
            lc = ev.get("lifecycle") or {}
            new_state = str(lc.get("state") or ("OPEN" if st_val.lower() == "fail" else "CLOSED"))
            prev = existing_lc.get(key)
            reopen_cnt = int(prev["reopen_count"]) if prev else 0
            if new_state == "REOPENED":
                reopen_cnt += 1
            conn.execute(
                """
                INSERT OR REPLACE INTO finding_lifecycle (
                    finding_key, check_id, affected_asset, current_state, last_run_id,
                    last_status, reopen_count, updated_utc, detail_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key,
                    str(f.check_id),
                    str(f.affected_asset),
                    new_state,
                    run_id,
                    st_val,
                    reopen_cnt,
                    now_utc,
                    json.dumps(lc, default=str),
                ),
            )

        # 4. M25 remediation tracking + lifecycle closure sync
        for trec in (remediation_summary or {}).get("tracking_records") or []:
            rem_st = str(trec.get("remediation_status") or "")
            cid = str(trec.get("check_id") or "")
            asset = str(trec.get("affected_asset") or "")
            conn.execute(
                """
                INSERT INTO remediation_tracking (
                    run_id, check_id, affected_asset, remediation_status, before_risk, after_risk, verified_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    cid,
                    asset,
                    rem_st,
                    float(trec.get("before_risk") or 0.0),
                    float(trec.get("after_risk") or 0.0),
                    str(trec.get("verified_utc") or now_utc),
                ),
            )
            if rem_st in ("VERIFIED_CLOSED", "UNVERIFIED_ABSENCE"):
                t_key = f"{cid}::{asset}"
                lc_target = "VERIFIED_CLOSED" if rem_st == "VERIFIED_CLOSED" else "RESOLVED"
                prev = existing_lc.get(t_key)
                reopen_cnt = int(prev["reopen_count"]) if prev else 0
                conn.execute(
                    """
                    INSERT OR REPLACE INTO finding_lifecycle (
                        finding_key, check_id, affected_asset, current_state, last_run_id,
                        last_status, reopen_count, updated_utc, detail_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        t_key,
                        cid,
                        asset,
                        lc_target,
                        run_id,
                        "Verified Pass" if rem_st == "VERIFIED_CLOSED" else "Resolved",
                        reopen_cnt,
                        now_utc,
                        json.dumps({"state": lc_target, "remediation_status": rem_st}, default=str),
                    ),
                )

        if (fp_stats or {}).get("reopened_count"):
            conn.execute(
                "INSERT INTO audit_events (run_id, timestamp_utc, event_type, detail) VALUES (?, ?, ?, ?)",
                (run_id, now_utc, "findings_reopened", f"Automatically reopened {fp_stats['reopened_count']} finding(s)"),
            )
        conn.commit()


def get_run_validation_rows(db_path: Path, run_id: int) -> List[Dict[str, Any]]:
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM finding_validation_history WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_run_evidence_rows(db_path: Path, run_id: int) -> List[Dict[str, Any]]:
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT m.check_id, m.affected_asset, m.fingerprint, m.evidence_id, m.sha256,
                   m.linked_utc, r.media_type, r.size_bytes, r.provenance_json, r.storage_relpath
            FROM finding_evidence_map m
            LEFT JOIN evidence_repository r ON m.evidence_id = r.evidence_id
            WHERE m.run_id = ?
            ORDER BY m.id ASC
            """,
            (run_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_run_remediation_rows(db_path: Path, run_id: int) -> List[Dict[str, Any]]:
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM remediation_tracking WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
    return [dict(r) for r in rows]

