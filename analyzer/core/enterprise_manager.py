from __future__ import annotations

"""
TIRtcp Enterprise Multi-Client, RBAC & Centralized Asset Inventory Engine (M34-M36 - v4.4.0)
- Multi-client tenant isolation (`clients` & `engagement_tenants`).
- Token-scoped RBAC extending analyzer/core/governance_rbac.py across API, workflow & ticketing.
- Centralized cross-run asset inventory (`asset_inventory`).
"""

import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.governance_rbac import ROLE_PERMISSIONS as BASE_ROLE_PERMISSIONS
from analyzer.core.tir_database import _connect, init_and_migrate_db

ENTERPRISE_ROLE_PERMISSIONS: Dict[str, set[str]] = {
    "admin": BASE_ROLE_PERMISSIONS["admin"] | {
        "run:read", "finding:read", "workflow:transition", "schedule:manage",
        "ticket:create", "client:manage", "worker:manage", "report:read", "audit:read",
    },
    "assessor": BASE_ROLE_PERMISSIONS["assessor"] | {
        "run:read", "finding:read", "workflow:transition", "schedule:manage",
        "ticket:create", "worker:manage", "report:read",
    },
    "reviewer": BASE_ROLE_PERMISSIONS["reviewer"] | {
        "run:read", "finding:read", "workflow:transition", "report:read", "audit:read",
    },
    "auditor": BASE_ROLE_PERMISSIONS["auditor"] | {
        "run:read", "finding:read",
    },
}


@dataclass
class TokenPrincipal:
    token: str
    operator: str
    role: str
    client_ids: List[str] = field(default_factory=list)  # Empty = global across all clients


def check_enterprise_permission(role: str, action: str) -> bool:
    perms = ENTERPRISE_ROLE_PERMISSIONS.get((role or "").strip().lower(), set())
    return action in perms


def authenticate_principal(
    supplied_token: str,
    static_admin_token: Optional[str] = None,
    principals: Optional[List[TokenPrincipal]] = None,
) -> Optional[TokenPrincipal]:
    """Authenticate Bearer token against multi-tenant principals or legacy single admin token."""
    clean = (supplied_token or "").strip()
    if principals:
        for p in principals:
            if p.token and hmac.compare_digest(clean, p.token):
                return p
    if static_admin_token:
        if clean and hmac.compare_digest(clean, static_admin_token.strip()):
            return TokenPrincipal(token=static_admin_token, operator="api-admin", role="admin", client_ids=[])
        return None
    if not principals:
        return TokenPrincipal(token="", operator="local-console", role="admin", client_ids=[])
    return None


def authorize_principal(
    principal: Optional[TokenPrincipal],
    action: str,
    client_id: Optional[str] = None,
) -> bool:
    if principal is None:
        return False
    if not check_enterprise_permission(principal.role, action):
        return False
    if client_id and principal.client_ids and client_id not in principal.client_ids:
        return False
    return True


def register_client(
    db_path: Path,
    client_id: str,
    name: str,
    industry: str = "",
    tier: str = "standard",
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    init_and_migrate_db(db_path)
    ts = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO clients (client_id, name, industry, tier, created_utc, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (client_id, name, industry, tier, ts, json.dumps(metadata or {})),
        )
        conn.commit()
    return {"client_id": client_id, "name": name, "industry": industry, "tier": tier, "created_utc": ts}


def list_clients(db_path: Path, allowed_client_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM clients ORDER BY client_id ASC").fetchall()
    out = [dict(r) for r in rows]
    if allowed_client_ids:
        allowed = set(allowed_client_ids)
        out = [c for c in out if c["client_id"] in allowed]
    return out


def assign_engagement_to_client(
    db_path: Path,
    engagement_id: str,
    client_id: str,
    owner: str = "tirtcp",
) -> None:
    init_and_migrate_db(db_path)
    ts = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        # Ensure client record exists
        existing = conn.execute("SELECT 1 FROM clients WHERE client_id = ?", (client_id,)).fetchone()
        if not existing:
            conn.execute(
                "INSERT INTO clients (client_id, name, industry, tier, created_utc, metadata_json) VALUES (?, ?, '', 'standard', ?, '{}')",
                (client_id, client_id, ts),
            )
        conn.execute(
            """
            INSERT OR REPLACE INTO engagement_tenants (engagement_id, client_id, owner, status, created_utc)
            VALUES (?, ?, ?, 'ACTIVE', ?)
            """,
            (engagement_id, client_id, owner, ts),
        )
        conn.commit()


def get_run_client_id(db_path: Path, run_id: int) -> Optional[str]:
    if not Path(db_path).exists():
        return None
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT t.client_id
            FROM engagements e
            LEFT JOIN engagement_tenants t ON e.engagement_id = t.engagement_id
            WHERE e.run_id = ?
            """,
            (run_id,),
        ).fetchone()
    return str(row["client_id"]) if (row and row["client_id"]) else None


def upsert_central_assets(
    db_path: Path,
    assets: List[Dict[str, Any]],
    client_id: str = "default",
    run_id: Optional[int] = None,
) -> int:
    """Persist/update centralized asset inventory across engagements."""
    if not assets:
        return 0
    init_and_migrate_db(db_path)
    now_utc = datetime.now(timezone.utc).isoformat()
    count = 0
    with _connect(db_path) as conn:
        for a in assets:
            if not isinstance(a, dict):
                continue
            host_or_ip = str(a.get("hostname") or a.get("ip") or "").strip().lower()
            if not host_or_ip:
                continue
            key = f"{client_id}::{host_or_ip}"
            prev = conn.execute("SELECT first_seen_utc FROM asset_inventory WHERE asset_key = ?", (key,)).fetchone()
            first_seen = str(prev["first_seen_utc"]) if prev else now_utc
            conn.execute(
                """
                INSERT OR REPLACE INTO asset_inventory (
                    asset_key, client_id, ip, hostname, os_guess, role, criticality, zone,
                    open_ports_json, first_seen_utc, last_seen_utc, last_run_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key,
                    client_id,
                    str(a.get("ip") or ""),
                    str(a.get("hostname") or ""),
                    str(a.get("os_guess") or ""),
                    str(a.get("role") or ""),
                    str(a.get("criticality") or ""),
                    str(a.get("zone") or ""),
                    json.dumps(a.get("open_ports") or []),
                    first_seen,
                    now_utc,
                    run_id,
                ),
            )
            count += 1
        conn.commit()
    return count


def query_central_assets(
    db_path: Path,
    client_id: Optional[str] = None,
    allowed_client_ids: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    if not Path(db_path).exists():
        return []
    init_and_migrate_db(db_path)
    with _connect(db_path) as conn:
        if client_id:
            rows = conn.execute("SELECT * FROM asset_inventory WHERE client_id = ? ORDER BY asset_key ASC", (client_id,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM asset_inventory ORDER BY asset_key ASC").fetchall()
    out: List[Dict[str, Any]] = []
    allowed = set(allowed_client_ids or [])
    for r in rows:
        item = dict(r)
        if allowed and item["client_id"] not in allowed:
            continue
        try:
            item["open_ports"] = json.loads(item.pop("open_ports_json", "[]") or "[]")
        except ValueError:
            item["open_ports"] = []
        out.append(item)
    return out
