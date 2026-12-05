from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

DEFAULT_INFRA_PORTS: Dict[int, str] = {
    53: "dns",
    80: "http",
    88: "kerberos",
    135: "msrpc",
    139: "netbios-ssn",
    389: "ldap",
    443: "https",
    445: "smb",
    636: "ldaps",
    1433: "mssql",
    3268: "ldap-gc",
    3269: "ldaps-gc",
    3389: "rdp",
    5985: "winrm-http",
    5986: "winrm-https",
}


def expand_target_specs(specs: List[str], max_hosts: int = 1024) -> List[str]:
    """Expand CIDR ranges, IP ranges, and hostnames safely within max_hosts cap."""
    targets: List[str] = []
    seen: set[str] = set()
    for raw in specs:
        item = raw.strip()
        if not item:
            continue
        if "/" in item:
            try:
                net = ipaddress.ip_network(item, strict=False)
                hosts_iter = net.hosts() if net.num_addresses > 2 else [net.network_address]
                for addr in hosts_iter:
                    s = str(addr)
                    if s not in seen:
                        seen.add(s)
                        targets.append(s)
                        if len(targets) >= max_hosts:
                            return targets
                continue
            except ValueError:
                pass
        if item not in seen:
            seen.add(item)
            targets.append(item)
            if len(targets) >= max_hosts:
                return targets
    return targets


def _probe_tcp_port(host: str, port: int, timeout: float = 1.2) -> Optional[Dict[str, Any]]:
    service = DEFAULT_INFRA_PORTS.get(port, f"tcp/{port}")
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(min(timeout, 0.8))
            banner = ""
            if port in (80, 5985):
                try:
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii"))
                    banner = sock.recv(512).decode("utf-8", errors="replace").splitlines()[0][:140]
                except OSError:
                    banner = ""
            else:
                try:
                    raw = sock.recv(256)
                    if raw:
                        banner = raw.decode("utf-8", errors="replace").strip()[:140]
                except OSError:
                    banner = ""
            return {"port": port, "protocol": "tcp", "service": service, "banner": banner}
    except OSError:
        return None


def classify_asset_role(open_ports: List[int], hostname: str = "") -> Tuple[str, str, str]:
    """Infer OS family, infrastructure role, and asset criticality from service profile."""
    pset = set(open_ports)
    h_low = hostname.lower()
    if 88 in pset and ({389, 636, 3268} & pset):
        return "Windows Server", "Domain Controller", "Critical"
    if 1433 in pset:
        return "Windows Server", "Database Server (MSSQL)", "Critical"
    if 445 in pset and ({135, 3389, 5985, 5986} & pset):
        role = "File / Application Server" if ("srv" in h_low or "fs" in h_low or 5985 in pset or 5986 in pset) else "Windows Host"
        crit = "High" if "Server" in role else "Medium"
        return "Windows", role, crit
    if 445 in pset or 3389 in pset:
        return "Windows", "Windows Workstation / Server", "Medium"
    if {80, 443} & pset:
        return "Network / Linux / Web", "Internal Web / Service Host", "Medium"
    return "Unknown", "Internal Network Host", "Low"


def discover_host(
    target: str,
    ports: Optional[List[int]] = None,
    timeout: float = 1.2,
) -> Dict[str, Any]:
    """Perform safe TCP service discovery and DNS resolution on one host."""
    scan_ports = ports or sorted(DEFAULT_INFRA_PORTS.keys())
    ip_addr = target
    hostname = target
    try:
        ip_addr = socket.gethostbyname(target)
    except OSError:
        ip_addr = target
    try:
        rdns = socket.gethostbyaddr(ip_addr)[0]
        if rdns:
            hostname = rdns
    except OSError:
        hostname = target

    services: List[Dict[str, Any]] = []
    for port in scan_ports:
        res = _probe_tcp_port(ip_addr, port, timeout=timeout)
        if res:
            services.append(res)

    open_ports = [s["port"] for s in services]
    os_guess, role, criticality = classify_asset_role(open_ports, hostname)
    return {
        "ip": ip_addr,
        "hostname": hostname,
        "reachable": bool(services),
        "open_ports": open_ports,
        "services": services,
        "os_guess": os_guess,
        "role": role,
        "criticality": criticality,
        "discovered_utc": datetime.now(timezone.utc).isoformat(),
    }


def discover_internal_assets(
    target_specs: List[str],
    ports: Optional[List[int]] = None,
    timeout: float = 1.2,
    max_workers: int = 16,
    offline_assets: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    """Discover internal assets (live parallel sweep or offline inventory) and return inventory + summary finding."""
    if offline_assets is not None:
        assets: List[Dict[str, Any]] = []
        for rec in offline_assets:
            open_ports = [int(s["port"]) for s in (rec.get("services") or []) if "port" in s]
            if not open_ports and rec.get("open_ports"):
                open_ports = [int(p) for p in rec["open_ports"]]
            os_guess, role, crit = classify_asset_role(open_ports, str(rec.get("hostname", "")))
            assets.append({
                "ip": str(rec.get("ip", "")),
                "hostname": str(rec.get("hostname") or rec.get("ip", "")),
                "reachable": bool(rec.get("reachable", True)),
                "open_ports": open_ports,
                "services": rec.get("services") or [{"port": p, "protocol": "tcp", "service": DEFAULT_INFRA_PORTS.get(p, f"tcp/{p}"), "banner": ""} for p in open_ports],
                "os_guess": rec.get("os_guess") or os_guess,
                "role": rec.get("role") or role,
                "criticality": rec.get("criticality") or crit,
                "zone": str(rec.get("zone") or ""),
                "discovered_utc": rec.get("discovered_utc") or datetime.now(timezone.utc).isoformat(),
            })
    else:
        targets = expand_target_specs(target_specs)
        assets = []
        with ThreadPoolExecutor(max_workers=max(1, min(max_workers, 64))) as pool:
            futs = {pool.submit(discover_host, t, ports, timeout): t for t in targets}
            for fut in as_completed(futs):
                try:
                    assets.append(fut.result())
                except Exception as exc:
                    t = futs[fut]
                    assets.append({"ip": t, "hostname": t, "reachable": False, "open_ports": [], "services": [], "error": str(exc)})
        assets.sort(key=lambda a: a.get("ip", ""))

    reachable = [a for a in assets if a.get("reachable")]
    dcs = [a["hostname"] for a in reachable if a.get("role") == "Domain Controller"]
    finding = Finding(
        check_id="TIRNET-DISC-001",
        title="Internal Network Asset & Service Discovery Inventory",
        category="TIRnet Internal Discovery",
        status=FindingStatus.OBSERVATION,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        affected_asset=", ".join(target_specs[:5]) if target_specs else "internal-network",
        summary=(
            f"Discovered {len(reachable)} reachable host(s) out of {len(assets)} target(s), "
            f"identifying {len(dcs)} Domain Controller(s) and "
            f"{sum(len(a.get('open_ports', [])) for a in reachable)} exposed service port(s)."
        ),
        evidence={
            "total_targets": len(assets),
            "reachable_hosts": len(reachable),
            "domain_controllers": dcs,
            "assets": reachable[:50],
            "detection_method": "offline_inventory" if offline_assets is not None else "tcp_connect_and_banner",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        },
        remediation="Verify all discovered services and Domain Controllers against the approved enterprise asset inventory.",
    )
    return assets, [finding]
