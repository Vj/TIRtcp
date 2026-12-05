from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from analyzer.core.schema import Finding, FindingStatus

DEFAULT_PROFILES_PATH = Path("config/tirnet_profiles.yaml")


def load_assessment_profile(profile_name: str, config_path: Path = DEFAULT_PROFILES_PATH) -> Dict[str, Any]:
    p = Path(config_path)
    if not p.exists():
        return {}
    data = yaml.safe_load(p.read_text(encoding="utf-8-sig", errors="replace")) or {}
    profiles = data.get("profiles") or {}
    return dict(profiles.get(profile_name) or {})


def enforce_scope_allowlist(
    targets: List[str],
    allowlist_cidrs: Optional[List[str]] = None,
    denylist_cidrs: Optional[List[str]] = None,
    max_hosts: int = 1024,
) -> Tuple[List[str], List[Dict[str, str]]]:
    allow_nets = [ipaddress.ip_network(c.strip(), strict=False) for c in (allowlist_cidrs or []) if c.strip()]
    deny_nets = [ipaddress.ip_network(c.strip(), strict=False) for c in (denylist_cidrs or []) if c.strip()]
    permitted: List[str] = []
    blocked: List[Dict[str, str]] = []

    for t in targets:
        if len(permitted) >= max_hosts:
            blocked.append({"target": t, "reason": f"max_hosts_cap ({max_hosts}) exceeded"})
            continue
        try:
            addr = ipaddress.ip_address(t)
        except ValueError:
            if allow_nets:
                blocked.append({"target": t, "reason": "non-IP hostname blocked while strict CIDR allowlist is active"})
            else:
                permitted.append(t)
            continue

        if any(addr in dn for dn in deny_nets):
            blocked.append({"target": t, "reason": "matched denylist CIDR"})
            continue
        if allow_nets and not any(addr in an for an in allow_nets):
            blocked.append({"target": t, "reason": "outside authorized allowlist CIDR"})
            continue
        permitted.append(t)

    return permitted, blocked


class TirnetCheckpointManager:
    def __init__(self, checkpoint_path: Path) -> None:
        self.path = Path(checkpoint_path)
        self.state: Dict[str, Any] = {"completed_hosts": [], "updated_utc": ""}
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8-sig", errors="replace"))
                if isinstance(loaded, dict):
                    self.state.update(loaded)
            except (OSError, ValueError):
                self.state = {"completed_hosts": [], "updated_utc": ""}

    def completed_set(self) -> set[str]:
        return set(str(h) for h in (self.state.get("completed_hosts") or []))

    def mark_completed(self, hosts: List[str]) -> None:
        merged = sorted(self.completed_set().union(str(h) for h in hosts if h))
        self.state["completed_hosts"] = merged
        self.state["updated_utc"] = datetime.now(timezone.utc).isoformat()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.state, indent=2), encoding="utf-8")


def apply_triage_decisions(
    findings: List[Finding],
    triage_json_path: Optional[Path],
) -> Tuple[List[Finding], Dict[str, int]]:
    from analyzer.core.false_positive_manager import apply_false_positive_governance

    if not triage_json_path or not Path(triage_json_path).exists():
        return findings, {"total_reviewed": len(findings), "suppressed_false_positive": 0, "accepted_risk": 0}
    updated, stats = apply_false_positive_governance(
        findings,
        triage_json_path=triage_json_path,
        require_assessor=False,
    )
    return updated, {
        "total_reviewed": int(stats["total_reviewed"]),
        "suppressed_false_positive": int(stats["suppressed_false_positive"]),
        "accepted_risk": int(stats["accepted_risk"]),
    }


def compute_remediation_verification(
    previous_report_json: Optional[Path],
    current_findings: List[Finding],
) -> Optional[Dict[str, Any]]:
    from analyzer.core.remediation_verifier import verify_remediation

    return verify_remediation(current_findings=current_findings, previous_report_json=previous_report_json)


def _parse_semver(ver: str) -> Tuple[int, ...]:
    nums = []
    for part in str(ver or "0").strip().lstrip("vV").split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        nums.append(int(digits or 0))
    return tuple(nums)


def verify_signed_offline_package(
    package_path: Path,
    manifest_path: Path,
    hmac_secret: Optional[str] = None,
    require_hmac: bool = False,
    min_version: Optional[str] = None,
) -> Tuple[bool, str]:
    pkg = Path(package_path)
    man = Path(manifest_path)
    if not pkg.exists() or not man.exists():
        return False, "Package or manifest file missing"
    try:
        manifest = json.loads(man.read_text(encoding="utf-8-sig", errors="replace"))
        raw = pkg.read_bytes()
        actual_sha = hashlib.sha256(raw).hexdigest().lower()
        expected_sha = str(manifest.get("sha256") or "").strip().lower()
        if not expected_sha or not hmac.compare_digest(actual_sha, expected_sha):
            return False, f"SHA-256 mismatch (expected {expected_sha[:16]}, got {actual_sha[:16]})"

        has_sig = bool(manifest.get("hmac_sha256"))
        if hmac_secret is not None or require_hmac or has_sig:
            if hmac_secret is None:
                return False, "HMAC signature verification key is required"
            expected_sig = str(manifest.get("hmac_sha256") or "").strip().lower()
            actual_sig = hmac.new(hmac_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest().lower()
            if not expected_sig or not hmac.compare_digest(actual_sig, expected_sig):
                return False, "HMAC-SHA256 package signature verification failed"

        if min_version:
            pkg_ver = str(manifest.get("version") or "0.0.0")
            if _parse_semver(pkg_ver) < _parse_semver(min_version):
                return False, f"Package version '{pkg_ver}' rejected by anti-downgrade policy (min '{min_version}')"

        return True, f"Verified offline package '{pkg.name}' (SHA-256={actual_sha[:16]}...)"
    except Exception as exc:
        return False, f"Manifest verification error: {type(exc).__name__}: {exc}"
