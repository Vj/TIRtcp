"""
TIRtcp Assessment Workflow & Checkpoint Orchestrator (Phase 3 - Domain 12)
Supports:
  - Pre-assessment target & dependency validation
  - Assessment profiles ('quick', 'standard', 'deep')
  - Selective module execution (--only-modules)
  - Checkpoint persistence & resume of interrupted assessments
  - Per-stage execution timing and timeout budget tracking
"""

from __future__ import annotations

import json
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

PROFILES: Dict[str, Dict[str, Any]] = {
    "quick": {"description": "Fast static PE, string, secret & config triage", "stage_timeout_sec": 30},
    "standard": {"description": "Full static, network PCAP, SAST/DAST & host audit", "stage_timeout_sec": 120},
    "deep": {"description": "Comprehensive engagement including active probes & deep unpacking", "stage_timeout_sec": 300},
}


def validate_pre_assessment(target_path: Path, profile: str = "standard") -> Dict[str, Any]:
    """Validate target accessibility, profile name, and optional external toolchain availability."""
    errors: List[str] = []
    if not target_path.exists():
        errors.append(f"Target path does not exist: {target_path}")
    if profile not in PROFILES:
        errors.append(f"Unknown assessment profile: {profile!r} (expected one of {sorted(PROFILES)})")

    optional_tools = {
        tool: bool(shutil.which(tool))
        for tool in ("tshark", "frida", "ilspycmd", "jadx", "semgrep", "syft", "trivy")
    }
    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "profile": profile,
        "profile_config": PROFILES.get(profile, PROFILES["standard"]),
        "optional_toolchain": optional_tools,
    }


class CheckpointedOrchestrator:
    """Executes named assessment stages with checkpoint persistence, resume, and selective filtering."""

    def __init__(
        self,
        checkpoint_path: Path,
        resume: bool = False,
        only_modules: Optional[List[str]] = None,
        stage_timeout_sec: float = 120.0,
    ) -> None:
        self.checkpoint_path = checkpoint_path
        self.only_modules = {m.strip().lower() for m in (only_modules or []) if m.strip()}
        self.stage_timeout_sec = stage_timeout_sec
        self.state: Dict[str, Any] = {
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "completed_stages": {},
            "skipped_stages": [],
            "errors": [],
        }
        if resume and checkpoint_path.exists():
            try:
                loaded = json.loads(checkpoint_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and "completed_stages" in loaded:
                    self.state = loaded
            except (OSError, ValueError) as exc:
                self.state["errors"].append({"stage_id": "checkpoint_load", "error": f"{type(exc).__name__}: {exc}"})

    def _save(self) -> None:
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        self.state["updated_utc"] = datetime.now(timezone.utc).isoformat()
        self.checkpoint_path.write_text(json.dumps(self.state, indent=2), encoding="utf-8")

    def run_stage(self, stage_id: str, fn: Callable[[], Any]) -> Any:
        sid_low = stage_id.lower()
        if self.only_modules and sid_low not in self.only_modules:
            if stage_id not in self.state["skipped_stages"]:
                self.state["skipped_stages"].append(stage_id)
                self._save()
            return None

        if stage_id in self.state["completed_stages"]:
            return self.state["completed_stages"][stage_id].get("result_summary")

        t0 = time.perf_counter()
        try:
            out = fn()
            elapsed = round(time.perf_counter() - t0, 4)
            timed_out = elapsed > self.stage_timeout_sec
            self.state["completed_stages"][stage_id] = {
                "status": "TIMEOUT_EXCEEDED" if timed_out else "COMPLETED",
                "elapsed_sec": elapsed,
                "result_summary": out if isinstance(out, (int, str, float, bool, list, dict)) else str(type(out).__name__),
            }
            self._save()
            return out
        except Exception as exc:
            elapsed = round(time.perf_counter() - t0, 4)
            self.state["errors"].append({
                "stage_id": stage_id,
                "elapsed_sec": elapsed,
                "error": f"{type(exc).__name__}: {exc}",
            })
            self._save()
            return None
