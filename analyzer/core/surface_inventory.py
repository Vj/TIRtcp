"""
TIRtcp 6-Surface Attack-Surface Inventory & Completeness Gate
Inventories every entry point across 6 surfaces:
  1. Links, Endpoints & Sub-paths (normalized e.g. /orders/123 -> /orders/{id})
  2. Inputs & Entry Points (UI controls, CLI args, file associations, deeplinks, env/registry)
  3. Communications (HTTP/HTTPS, listeners, Named Pipes, COM, WebSocket, gRPC, DB)
  4. Storage (files, SQLite/LevelDB/IndexedDB, temp/autosave, logs, post-logout residue)
  5. Execution & Privilege (installer, services, scheduled tasks, updater, DLL search paths)
  6. Binary (signatures, mitigations, patch/license gates, embedded secrets)

Every entry carries an explicit verification state:
  Pass | Fail | Not applicable | Blocked | Not tested
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

VALID_STATES = ("Pass", "Fail", "Not applicable", "Blocked", "Not tested")
SURFACES = ("links_endpoints", "inputs_entrypoints", "communications", "storage", "execution_privilege", "binary")

_NUM_SEG_RE = re.compile(r"(?<=/)\d+(?=/|$)")
_UUID_SEG_RE = re.compile(r"(?<=/)[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)")


def normalize_endpoint_path(raw_url_or_path: str) -> str:
    """Normalize concrete IDs/UUIDs in paths (/orders/123 -> /orders/{id}) for deduplicated inventory."""
    parsed = urlparse(raw_url_or_path)
    path = parsed.path if parsed.scheme else raw_url_or_path.split("?", 1)[0]
    path = _UUID_SEG_RE.sub("{uuid}", path)
    path = _NUM_SEG_RE.sub("{id}", path)
    return path or "/"


@dataclass
class InventoryEntry:
    surface: str
    identifier: str
    discovered_by: str
    verify_points: List[str]
    state: str = "Not tested"
    reason: str = ""
    evidence_ref: str = ""
    candidate_status: str = "Confirmed"  # Candidate | Confirmed

    def __post_init__(self) -> None:
        if self.surface not in SURFACES:
            raise ValueError(f"Unknown surface: {self.surface}")
        if self.state not in VALID_STATES:
            raise ValueError(f"Invalid inventory state: {self.state}")


@dataclass
class AttackSurfaceInventory:
    build_sha256: str = ""
    tool_version: str = "2.0.0"
    entries: List[InventoryEntry] = field(default_factory=list)

    def add(self, entry: InventoryEntry) -> None:
        if entry.surface == "links_endpoints":
            entry.identifier = normalize_endpoint_path(entry.identifier)
        for existing in self.entries:
            if existing.surface == entry.surface and existing.identifier == entry.identifier:
                if entry.state in ("Pass", "Fail"):
                    existing.state = entry.state
                    existing.reason = entry.reason
                    existing.evidence_ref = entry.evidence_ref
                return
        self.entries.append(entry)

    def coverage_summary(self) -> Dict[str, Any]:
        per_surface: Dict[str, Dict[str, Any]] = {}
        for s in SURFACES:
            items = [e for e in self.entries if e.surface == s]
            applicable = [e for e in items if e.state != "Not applicable"]
            tested = [e for e in applicable if e.state in ("Pass", "Fail")]
            pct = round((len(tested) / len(applicable)) * 100.0, 1) if applicable else 100.0
            per_surface[s] = {
                "total": len(items),
                "tested": len(tested),
                "blocked": sum(1 for e in items if e.state == "Blocked"),
                "not_tested": sum(1 for e in items if e.state == "Not tested"),
                "coverage_pct": pct,
            }
        all_app = [e for e in self.entries if e.state != "Not applicable"]
        all_tested = [e for e in all_app if e.state in ("Pass", "Fail")]
        overall_pct = round((len(all_tested) / len(all_app)) * 100.0, 1) if all_app else 0.0
        return {"overall_coverage_pct": overall_pct, "surfaces": per_surface}

    def check_export_gate(self, min_coverage_pct: float = 80.0, tester_signoff: bool = False) -> tuple[bool, str]:
        """Block client report export unless coverage threshold is met or tester explicitly signs off gaps."""
        cov = self.coverage_summary()
        pct = cov["overall_coverage_pct"]
        unexplained = [e for e in self.entries if e.state in ("Blocked", "Not tested") and not e.reason.strip()]
        if unexplained:
            return False, f"Export blocked: {len(unexplained)} Blocked/Not-tested surface entry(s) lack a documented reason."
        if pct < min_coverage_pct and not tester_signoff:
            return False, f"Export blocked: overall surface coverage {pct}% < required {min_coverage_pct}% (pass --signoff-gaps to override)."
        return True, f"Completeness gate passed (coverage: {pct}%)."

    def to_dict(self) -> Dict[str, Any]:
        return {
            "build_sha256": self.build_sha256,
            "tool_version": self.tool_version,
            "coverage": self.coverage_summary(),
            "entries": [asdict(e) for e in self.entries],
        }
