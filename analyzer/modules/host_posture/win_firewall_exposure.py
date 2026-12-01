from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

LOOPBACK_ADDRS = {"127.0.0.1", "::1", "localhost"}


def audit_firewall_and_listeners(
    listeners: List[Dict[str, Any]],
    rules: List[Dict[str, Any]],
    target_label: str = "Windows Host",
) -> List[Finding]:
    """
    Correlate non-loopback listening sockets with overly permissive Inbound Windows Firewall
    Allow rules (Public profile, Any local/remote port or address, or unnecessary UDP allow).
    Maps to TCP-HOST-FW-001 (CWE-668).
    """
    findings: List[Finding] = []
    non_loopback = [
        l for l in listeners
        if str(l.get("LocalAddress", "")).strip().lower() not in LOOPBACK_ADDRS
        and str(l.get("State", "Listen")).lower() == "listen"
    ]

    risky_rules: List[Dict[str, Any]] = []
    for r in rules:
        enabled = str(r.get("Enabled", True)).lower() in ("true", "1", "yes")
        direction = str(r.get("Direction", "")).lower()
        action = str(r.get("Action", "")).lower()
        if not (enabled and direction == "inbound" and action == "allow"):
            continue

        profile = str(r.get("Profile", ""))
        local_port = str(r.get("LocalPort", "Any"))
        remote_addr = str(r.get("RemoteAddress", "Any"))
        proto = str(r.get("Protocol", "Any")).upper()

        reasons: List[str] = []
        if "public" in profile.lower() or "any" in profile.lower():
            reasons.append(f"Profile={profile}")
        if local_port.lower() == "any":
            reasons.append("LocalPort=Any")
        if remote_addr.lower() == "any":
            reasons.append("RemoteAddress=Any")
        if proto == "UDP":
            reasons.append("Protocol=UDP")

        if reasons and ("public" in profile.lower() or local_port.lower() == "any"):
            risky_rules.append({
                "display_name": r.get("DisplayName", "Unnamed Rule"),
                "program": r.get("Program", ""),
                "protocol": proto,
                "profile": profile,
                "local_port": local_port,
                "remote_address": remote_addr,
                "reasons": reasons,
            })

    if risky_rules:
        has_public_non_loopback = bool(non_loopback) and any("public" in x["profile"].lower() for x in risky_rules)
        findings.append(
            Finding(
                check_id="TCP-HOST-FW-001",
                title="Overly Permissive Inbound Windows Firewall Rules Exposing Service",
                category="Host & Network Exposure",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH if has_public_non_loopback else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=target_label,
                summary=(
                    f"Detected {len(risky_rules)} permissive inbound firewall allow rule(s) "
                    f"(Public/Any port or RemoteAddress=Any) alongside {len(non_loopback)} non-loopback "
                    "listening socket(s) (CWE-668)."
                ),
                evidence={
                    "non_loopback_listeners": non_loopback[:15],
                    "permissive_rules": risky_rules[:15],
                    "cwe": "CWE-668",
                },
                remediation=(
                    "Disable inbound rules on the Public profile, restrict LocalPort to the exact required "
                    "TCP port, restrict RemoteAddress to trusted subnets, remove unused UDP rules, or bind "
                    "the service strictly to 127.0.0.1 if remote access is unnecessary."
                ),
            )
        )
    return findings


def collect_and_audit_windows_firewall(
    target_name: str,
    snapshot_json_path: Optional[Path] = None,
) -> List[Finding]:
    """Audit an offline JSON snapshot or live Windows Firewall & TCP listeners for target_name."""
    if snapshot_json_path and snapshot_json_path.exists():
        snap = json.loads(snapshot_json_path.read_text(encoding="utf-8", errors="replace"))
        return audit_firewall_and_listeners(
            snap.get("listeners") or [],
            snap.get("rules") or [],
            target_label=target_name,
        )

    clean = "".join(ch for ch in (target_name or "") if ch.isalnum() or ch in ("_", "-", "."))
    if not clean:
        return []
    ps = (
        f"$name = '{clean}'; "
        "$pids = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like ('*' + $name + '*') } | Select-Object -ExpandProperty Id); "
        "$listeners = @(); "
        "if ($pids.Count -gt 0) { "
        "$listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $pids -contains $_.OwningProcess } | "
        "Select-Object LocalAddress, LocalPort, State, OwningProcess) }; "
        "$rules = @(Get-NetFirewallRule -DisplayName ('*' + $name + '*') -ErrorAction SilentlyContinue | ForEach-Object { "
        "$pf = $_ | Get-NetFirewallPortFilter; $af = $_ | Get-NetFirewallAddressFilter; $app = $_ | Get-NetFirewallApplicationFilter; "
        "[PSCustomObject]@{ DisplayName=$_.DisplayName; Enabled=$_.Enabled.ToString(); Direction=$_.Direction.ToString(); "
        "Action=$_.Action.ToString(); Profile=$_.Profile.ToString(); Protocol=$pf.Protocol; LocalPort=($pf.LocalPort -join ','); "
        "RemoteAddress=($af.RemoteAddress -join ','); Program=$app.Program } }); "
        "@{ listeners=$listeners; rules=$rules } | ConvertTo-Json -Depth 4"
    )
    try:
        out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True, timeout=12)
        if not out.strip():
            return []
        data = json.loads(out)
        listeners = data.get("listeners") or []
        rules = data.get("rules") or []
        if isinstance(listeners, dict):
            listeners = [listeners]
        if isinstance(rules, dict):
            rules = [rules]
        return audit_firewall_and_listeners(listeners, rules, target_label=target_name)
    except Exception:
        return []
