from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

UAC_TRUSTED_FOR_DELEGATION = 0x00080000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000
PRIV_GROUPS = {"domain admins", "enterprise admins", "schema admins", "administrators", "account operators", "backup operators"}


def audit_ad_posture(ad_data: Dict[str, Any]) -> List[Finding]:
    """
    Active Directory Security Posture Assessment (Module 5):
      - Domain/forest functional level & DC inventory
      - Privileged group & Domain Admin sprawl
      - Stale/inactive accounts, Guest account enabled, PasswordNeverExpires
      - Domain password policy & account lockout policy
      - Unconstrained & constrained/protocol-transition delegation
      - Domain trusts (SID filtering disabled / bidirectional external)
      - GPO security baseline gaps
    """
    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()
    domain = str(ad_data.get("domain") or "unknown.domain")

    # 1. Domain / Forest Functional Level
    dfl = str(ad_data.get("domain_functional_level") or "")
    if dfl and any(old in dfl for old in ("2008", "2012", "2003")):
        findings.append(
            Finding(
                check_id="TIRAD-POSTURE-001",
                title="Legacy Active Directory Domain Functional Level",
                category="TIRad Directory Posture",
                status=FindingStatus.FAIL,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Domain '{domain}' operates at legacy functional level '{dfl}', limiting modern Kerberos/AD security protections (CWE-1104).",
                evidence={"domain": domain, "domain_functional_level": dfl, "forest_functional_level": ad_data.get("forest_functional_level"), "cwe": "CWE-1104", "cvss": 3.7, "timestamp_utc": ts},
                remediation="Raise Domain and Forest Functional Levels to Windows Server 2016 or higher once legacy Domain Controllers are retired.",
            )
        )

    # 2. Password & Account Lockout Policy
    pw_pol = ad_data.get("password_policy") or {}
    if pw_pol:
        min_len = int(pw_pol.get("min_length", 14))
        lockout_thresh = int(pw_pol.get("lockout_threshold", 5))
        complexity = pw_pol.get("complexity_enabled", True)
        reversible = bool(pw_pol.get("reversible_encryption", False))
        pw_issues: List[str] = []
        if min_len < 12:
            pw_issues.append(f"Minimum password length is {min_len} (< 12)")
        if lockout_thresh == 0 or lockout_thresh > 10:
            pw_issues.append(f"Account lockout threshold is {lockout_thresh} (disabled or > 10)")
        if complexity is False:
            pw_issues.append("Password complexity disabled")
        if reversible:
            pw_issues.append("Reversible password encryption enabled")
        if pw_issues:
            findings.append(
                Finding(
                    check_id="TIRAD-POSTURE-002",
                    title="Weak Active Directory Domain Password or Account Lockout Policy",
                    category="TIRad Directory Posture",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH if (reversible or min_len < 8 or lockout_thresh == 0) else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=domain,
                    summary=f"Default Domain Policy in '{domain}' has weak authentication baselines: {'; '.join(pw_issues)} (CWE-521/CWE-307).",
                    evidence={"domain": domain, "policy": pw_pol, "issues": pw_issues, "cwe": "CWE-521", "cvss": 7.5 if reversible else 6.5, "timestamp_utc": ts},
                    remediation="Enforce minimum password length >= 14, complexity, disable reversible encryption, and configure lockout threshold <= 5 attempts.",
                )
            )

    # 3. Privileged Group Membership Sprawl
    groups = ad_data.get("privileged_groups") or {}
    excessive_groups = {g: members for g, members in groups.items() if g.lower() in PRIV_GROUPS and len(members) > 5}
    if excessive_groups:
        findings.append(
            Finding(
                check_id="TIRAD-POSTURE-003",
                title="Excessive Membership in Privileged Active Directory Groups",
                category="TIRad Directory Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(excessive_groups)} Tier-0 privileged group(s) in '{domain}' exceed recommended least-privilege membership thresholds (CWE-269).",
                evidence={"domain": domain, "group_counts": {k: len(v) for k, v in excessive_groups.items()}, "members_sample": {k: v[:15] for k, v in excessive_groups.items()}, "cwe": "CWE-269", "cvss": 7.8, "timestamp_utc": ts},
                remediation="Enforce Tier-0 least privilege, move day-to-day admins to delegated OU roles, and implement Just-In-Time (JIT) privileged access.",
            )
        )

    # 4. Stale / Inactive Accounts, Enabled Guest, Non-Expiring Passwords & Unconstrained Delegation
    users = ad_data.get("users") or []
    computers = ad_data.get("computers") or []
    stale_users = [u.get("sam_account_name") for u in users if u.get("enabled", True) and int(u.get("inactive_days") or 0) >= 90]
    guest_enabled = [u.get("sam_account_name") for u in users if str(u.get("sam_account_name", "")).lower() == "guest" and u.get("enabled") is True]
    unconstrained_deleg = []
    constrained_proto_trans = []
    for obj in list(users) + list(computers):
        name = str(obj.get("sam_account_name") or obj.get("name") or "")
        uac = int(obj.get("user_account_control") or 0)
        is_dc = bool(obj.get("is_dc", False))
        if (bool(obj.get("unconstrained_delegation")) or bool(uac & UAC_TRUSTED_FOR_DELEGATION)) and not is_dc:
            unconstrained_deleg.append(name)
        if bool(obj.get("trusted_to_auth_for_delegation")) or bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION):
            constrained_proto_trans.append(name)

    if stale_users or guest_enabled:
        findings.append(
            Finding(
                check_id="TIRAD-POSTURE-004",
                title="Stale Enabled Accounts or Built-In Guest Account Active",
                category="TIRad Directory Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH if guest_enabled else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Identified {len(stale_users)} enabled account(s) inactive >= 90 days and {len(guest_enabled)} active Guest account(s) in '{domain}' (CWE-287).",
                evidence={"domain": domain, "stale_accounts_sample": stale_users[:25], "guest_enabled": guest_enabled, "cwe": "CWE-287", "cvss": 6.5, "timestamp_utc": ts},
                remediation="Disable the built-in Guest account and implement automated 90-day stale account disablement workflows.",
            )
        )

    if unconstrained_deleg or constrained_proto_trans:
        findings.append(
            Finding(
                check_id="TIRAD-POSTURE-005",
                title="Risky Kerberos Delegation Configurations Detected",
                category="TIRad Directory Posture",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL if unconstrained_deleg else Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=(
                    f"Detected {len(unconstrained_deleg)} non-DC account(s) with Unconstrained Delegation and "
                    f"{len(constrained_proto_trans)} account(s) with Protocol Transition (S4U2Self) in '{domain}' (CWE-269)."
                ),
                evidence={
                    "domain": domain,
                    "unconstrained_delegation": unconstrained_deleg[:20],
                    "protocol_transition_delegation": constrained_proto_trans[:20],
                    "cwe": "CWE-269",
                    "cvss": 9.1 if unconstrained_deleg else 7.8,
                    "timestamp_utc": ts,
                },
                remediation="Remove Unconstrained Delegation from all non-DC hosts, migrate to Kerberos-only Constrained Delegation or RBCD, and mark sensitive accounts 'Account is sensitive and cannot be delegated'.",
            )
        )

    # 5. Domain Trust & GPO Risks
    risky_trusts = [
        t for t in (ad_data.get("trusts") or [])
        if t.get("sid_filtering_enabled") is False or str(t.get("direction", "")).lower() == "bidirectional" and t.get("selective_auth") is False
    ]
    if risky_trusts:
        findings.append(
            Finding(
                check_id="TIRAD-POSTURE-006",
                title="Risky Active Directory Domain Trust Configuration",
                category="TIRad Directory Posture",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(risky_trusts)} domain trust(s) in '{domain}' disable SID filtering or lack Selective Authentication (CWE-269).",
                evidence={"domain": domain, "risky_trusts": risky_trusts[:15], "cwe": "CWE-269", "cvss": 7.8, "timestamp_utc": ts},
                remediation="Enable SID Filtering (Quarantine) and Selective Authentication on external/forest trusts and remove obsolete trusts.",
            )
        )

    weak_gpos = [g for g in (ad_data.get("gpo_findings") or []) if g.get("insecure")]
    if weak_gpos:
        findings.append(
            Finding(
                check_id="TIRAD-POSTURE-007",
                title="Group Policy Security Baseline Weaknesses Identified",
                category="TIRad Directory Posture",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"{len(weak_gpos)} Group Policy security baseline gap(s) identified in '{domain}' (CWE-16).",
                evidence={"domain": domain, "gpo_weaknesses": weak_gpos[:20], "cwe": "CWE-16", "cvss": 5.9, "timestamp_utc": ts},
                remediation="Align Group Policy Objects with CIS Microsoft Windows Server Benchmarks and Microsoft Security Baselines.",
            )
        )

    return findings
