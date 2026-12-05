from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

SECRET_ENV_KEY_RE = re.compile(
    r"(?:SECRET|TOKEN|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|AUTH[_-]?KEY|CREDENTIAL)",
    re.IGNORECASE,
)


def audit_docker_container_inspect(
    containers: List[Dict[str, Any]],
    top_processes: Optional[Dict[str, List[str]]] = None,
) -> List[Finding]:
    """
    Audit Docker container inspect JSON records (offline export or live docker inspect) for:
      - Cleartext secrets in Config.Env (TCP-DKR-ENV-001, CWE-526) with strict value redaction
      - Root user execution in Config.User / docker top (TCP-DKR-USR-001, CWE-250)
      - Missing Memory, CPU, and PID resource constraints (TCP-DKR-RES-001, CWE-770)
    """
    findings: List[Finding] = []
    top_map = top_processes or {}

    for container in containers:
        if not isinstance(container, dict):
            continue
        cname = str(container.get("Name") or container.get("Id") or "unknown-container").lstrip("/")
        cfg = container.get("Config") or {}
        host_cfg = container.get("HostConfig") or {}

        # 1. Cleartext sensitive environment variables (CWE-526)
        env_list = cfg.get("Env") or []
        exposed_keys: List[Dict[str, Any]] = []
        for entry in env_list:
            if not isinstance(entry, str) or "=" not in entry:
                continue
            k, v = entry.split("=", 1)
            if SECRET_ENV_KEY_RE.search(k) and v.strip():
                exposed_keys.append({"variable": k, "value_length": len(v), "redacted": True})

        if exposed_keys:
            findings.append(
                Finding(
                    check_id="TCP-DKR-ENV-001",
                    title="Sensitive Information Exposure Through Container Environment Variables",
                    category="Container & Runtime Posture",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_asset=f"docker://{cname}",
                    summary=(
                        f"Container '{cname}' stores {len(exposed_keys)} sensitive secret(s) in cleartext "
                        f"Config.Env ({', '.join(x['variable'] for x in exposed_keys[:5])}), retrievable via "
                        "docker inspect (CWE-526)."
                    ),
                    evidence={"container": cname, "exposed_variables": exposed_keys, "cwe": "CWE-526"},
                    remediation=(
                        "Rotate exposed secrets immediately, migrate secrets to Docker secrets or a mounted "
                        "file-based secret store with 0400 permissions, and restrict Docker daemon access."
                    ),
                )
            )

        # 2. Container running as root (CWE-250)
        configured_user = str(cfg.get("User") or "").strip()
        proc_users = top_map.get(cname, [])
        running_as_root = (
            configured_user in ("", "0", "root", "0:0")
            or any(str(u).strip().lower() in ("root", "0") for u in proc_users)
        )
        if running_as_root:
            privileged = bool(host_cfg.get("Privileged", False))
            readonly_rootfs = bool(host_cfg.get("ReadonlyRootfs", False))
            sec_opt = host_cfg.get("SecurityOpt") or []
            no_new_privs = any("no-new-privileges" in str(s).lower() for s in sec_opt)
            findings.append(
                Finding(
                    check_id="TCP-DKR-USR-001",
                    title="Docker Container Running with Root User Privileges",
                    category="Container & Runtime Posture",
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH if privileged else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_asset=f"docker://{cname}",
                    summary=(
                        f"Container '{cname}' executes as root (Config.User={configured_user!r}); "
                        f"mitigations observed: Privileged={privileged}, ReadonlyRootfs={readonly_rootfs}, "
                        f"no-new-privileges={no_new_privs} (CWE-250)."
                    ),
                    evidence={
                        "container": cname,
                        "configured_user": configured_user or "<empty/default-root>",
                        "top_process_users": proc_users[:10],
                        "privileged": privileged,
                        "readonly_rootfs": readonly_rootfs,
                        "no_new_privileges": no_new_privs,
                        "cwe": "CWE-250",
                    },
                    remediation=(
                        "Configure a dedicated non-root UID/GID in the Dockerfile (USER) or compose config, "
                        "retain no-new-privileges:true and read-only rootfs, and drop unused Linux capabilities."
                    ),
                )
            )

        # 3. Missing Memory / CPU / PID resource constraints (CWE-770)
        mem_limit = int(host_cfg.get("Memory") or 0)
        nano_cpus = int(host_cfg.get("NanoCpus") or 0)
        cpu_quota = int(host_cfg.get("CpuQuota") or 0)
        pids_limit = host_cfg.get("PidsLimit")

        missing_limits: List[str] = []
        if mem_limit <= 0:
            missing_limits.append("Memory")
        if nano_cpus <= 0 and cpu_quota <= 0:
            missing_limits.append("CPU (NanoCpus/CpuQuota)")
        if pids_limit is None or int(pids_limit) <= 0:
            missing_limits.append("PidsLimit")

        if missing_limits:
            findings.append(
                Finding(
                    check_id="TCP-DKR-RES-001",
                    title="Missing Resource Constraints in Docker Container",
                    category="Container & Runtime Posture",
                    status=FindingStatus.FAIL,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_asset=f"docker://{cname}",
                    summary=(
                        f"Container '{cname}' lacks explicit resource limits for: {', '.join(missing_limits)} "
                        "(CWE-770)."
                    ),
                    evidence={
                        "container": cname,
                        "missing_limits": missing_limits,
                        "memory": mem_limit,
                        "nano_cpus": nano_cpus,
                        "cpu_quota": cpu_quota,
                        "pids_limit": pids_limit,
                        "cwe": "CWE-770",
                    },
                    remediation=(
                        "Configure explicit memory (--memory), CPU (--cpus), and process (--pids-limit) caps "
                        "in container orchestration/compose definitions."
                    ),
                )
            )

    return findings


def collect_and_audit_docker_runtime(
    container_filter: Optional[str] = None,
    inspect_json_path: Optional[Path] = None,
) -> List[Finding]:
    """Load an offline docker inspect JSON file or query local Docker CLI safely."""
    if inspect_json_path and inspect_json_path.exists():
        raw = json.loads(inspect_json_path.read_text(encoding="utf-8", errors="replace"))
        records = raw if isinstance(raw, list) else [raw]
        return audit_docker_container_inspect(records)

    try:
        cmd = ["docker", "ps", "-q"]
        if container_filter:
            cmd.extend(["--filter", f"name={container_filter}"])
        ids = [ln.strip() for ln in subprocess.check_output(cmd, text=True, timeout=8).splitlines() if ln.strip()]
        if not ids:
            return []
        inspect_raw = subprocess.check_output(["docker", "inspect", *ids], text=True, timeout=10)
        records = json.loads(inspect_raw)
        top_map: Dict[str, List[str]] = {}
        for rec in records:
            cname = str(rec.get("Name") or "").lstrip("/")
            if not cname:
                continue
            try:
                top_out = subprocess.check_output(["docker", "top", cname, "-eo", "user"], text=True, timeout=6)
                users = [u.strip() for u in top_out.splitlines()[1:] if u.strip()]
                top_map[cname] = sorted(set(users))
            except (OSError, ValueError):
                top_map[cname] = []
        return audit_docker_container_inspect(records, top_processes=top_map)
    except Exception as exc:
        return [
            Finding(
                check_id="TCP-DKR-ENV-001",
                title="Docker Runtime Posture Audit Skipped (Docker CLI Unavailable)",
                category="Container & Runtime Posture",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_asset="docker://local",
                summary=f"Live Docker inspection skipped: {type(exc).__name__}: {exc}. Supply --docker-inspect-json for offline review.",
                evidence={"error": str(exc)},
            )
        ]
