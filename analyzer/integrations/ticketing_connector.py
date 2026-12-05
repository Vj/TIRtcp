from __future__ import annotations

"""
TIRtcp Enterprise Ticketing Connectors (M41 - v4.4.0)
Generates secret-scrubbed, priority-filtered ticket payloads for Jira, ServiceNow, and GitHub Issues,
with offline JSON export and optional authenticated webhook/REST dispatch via api_and_webhooks.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.integrations.api_and_webhooks import dispatch_webhook_with_retry
from analyzer.integrations.siem_exporter import SEV_RANK, _normalize_finding, _scrub


def build_ticket_payloads(
    findings: List[Any],
    provider: str = "jira",
    engagement_id: str = "TIRNET-ENG",
    client_id: str = "default",
    project_key: str = "SEC",
    min_severity: str = "high",
) -> List[Dict[str, Any]]:
    """Build Jira, ServiceNow, or GitHub ticket payloads for active Fail findings at/above min_severity."""
    prov = (provider or "jira").strip().lower()
    min_rank = SEV_RANK.get(min_severity.strip().lower(), 3)
    tickets: List[Dict[str, Any]] = []

    for raw in findings or []:
        f = _normalize_finding(raw)
        if f["status"].strip().lower() != "fail":
            continue
        sev_low = f["severity"].strip().lower()
        if SEV_RANK.get(sev_low, 0) < min_rank:
            continue

        title = _scrub(f"[{f['check_id']}] {f['title']} ({f['affected_asset']})")[:180]
        desc = _scrub(
            f"Client: {client_id}\nEngagement: {engagement_id}\nSeverity: {f['severity']}\n"
            f"Asset: {f['affected_asset']}\nSummary: {f['summary']}\nRemediation: {f['remediation']}"
        )

        if prov == "servicenow":
            urgency = "1" if sev_low == "critical" else ("2" if sev_low == "high" else "3")
            tickets.append({
                "provider": "servicenow",
                "short_description": title,
                "description": desc,
                "urgency": urgency,
                "impact": urgency,
                "category": "Security",
                "correlation_id": f"{client_id}:{engagement_id}:{f['check_id']}:{f['affected_asset']}",
            })
        elif prov == "github":
            tickets.append({
                "provider": "github",
                "title": title,
                "body": desc,
                "labels": ["security", f"severity:{sev_low}", f"client:{client_id}"],
            })
        else:
            prio = "Highest" if sev_low == "critical" else ("High" if sev_low == "high" else "Medium")
            tickets.append({
                "provider": "jira",
                "fields": {
                    "project": {"key": project_key},
                    "summary": title,
                    "description": desc,
                    "issuetype": {"name": "Security Finding"},
                    "priority": {"name": prio},
                    "labels": ["tirtcp", sev_low, client_id, engagement_id],
                },
            })

    return tickets


def export_tickets_json(
    findings: List[Any],
    out_path: Path,
    provider: str = "jira",
    engagement_id: str = "TIRNET-ENG",
    client_id: str = "default",
    project_key: str = "SEC",
    min_severity: str = "high",
) -> Path:
    tickets = build_ticket_payloads(
        findings,
        provider=provider,
        engagement_id=engagement_id,
        client_id=client_id,
        project_key=project_key,
        min_severity=min_severity,
    )
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        json.dumps(
            {
                "generated_utc": datetime.now(timezone.utc).isoformat(),
                "provider": provider,
                "client_id": client_id,
                "engagement_id": engagement_id,
                "ticket_count": len(tickets),
                "tickets": tickets,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return p


def dispatch_tickets(
    findings: List[Any],
    endpoint_url: str,
    api_token: Optional[str] = None,
    provider: str = "jira",
    engagement_id: str = "TIRNET-ENG",
    client_id: str = "default",
    project_key: str = "SEC",
    min_severity: str = "high",
) -> Dict[str, Any]:
    """Dispatch priority tickets to a REST ticketing endpoint with retry."""
    tickets = build_ticket_payloads(
        findings,
        provider=provider,
        engagement_id=engagement_id,
        client_id=client_id,
        project_key=project_key,
        min_severity=min_severity,
    )
    if not tickets:
        return {"dispatched": 0, "failed": 0, "detail": "No qualifying findings"}
    ok_cnt = 0
    fail_cnt = 0
    for t in tickets[:25]:
        res = dispatch_webhook_with_retry(endpoint_url, t, api_token=api_token, max_retries=2)
        if res.get("delivered"):
            ok_cnt += 1
        else:
            fail_cnt += 1
    return {"dispatched": ok_cnt, "failed": fail_cnt, "provider": provider}
