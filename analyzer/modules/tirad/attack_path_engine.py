from __future__ import annotations

import html
import json
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from analyzer.core.schema import Finding

TIER0_TOKENS = (
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "krbtgt",
    "adminsdholder",
    "domain controllers",
    "tier-0",
)


def _is_tier0_node(node_name: str) -> bool:
    low = str(node_name or "").strip().lower()
    return any(tok in low for tok in TIER0_TOKENS)


def _build_combined_edges(
    acl_graph: Optional[Dict[str, Any]],
    findings: List[Finding],
) -> List[Dict[str, Any]]:
    edges: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str]] = set()

    def _add(src: str, rel: str, dst: str, confidence: str = "confirmed", evidence_ref: str = "") -> None:
        s, r, d = src.strip(), rel.strip(), dst.strip()
        if not s or not d or s == d:
            return
        key = (s, r, d)
        if key not in seen:
            seen.add(key)
            edges.append({
                "source": s,
                "relation": r,
                "target": d,
                "confidence": confidence,
                "evidence_ref": evidence_ref or rel,
            })

    for e in (acl_graph or {}).get("edges") or []:
        if isinstance(e, dict):
            edge_conf = str(e.get("confidence") or ("potential" if e.get("potential") else "confirmed")).lower()
            _add(
                str(e.get("source", "")),
                str(e.get("relation", "Control")),
                str(e.get("target", "")),
                confidence=edge_conf,
                evidence_ref=str(e.get("evidence_ref") or "ad_acl_graph"),
            )

    # Synthesize cross-module privilege paths from FAIL findings with validation-derived confidence
    for f in findings or []:
        st = str(getattr(f.status, "value", f.status) or "").strip().lower()
        if st != "fail":
            continue
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        val_cls = str((ev.get("validation") or {}).get("classification") or "").lower()
        conf_val = val_cls if val_cls in ("confirmed", "probable", "potential") else (
            "confirmed" if str(getattr(f.confidence, "value", f.confidence)).lower() == "high" else "potential"
        )
        cid = str(f.check_id)
        ev_refs = [r.get("evidence_id") for r in (ev.get("evidence_refs") or []) if isinstance(r, dict) and r.get("evidence_id")]
        ev_label = f"{cid} ({','.join(ev_refs[:2])})" if ev_refs else cid

        if cid == "TIRAD-ADCS-001":
            for tpl in ev.get("esc1_templates") or []:
                tname = str(tpl.get("template") or "ADCS-Template")
                for p in tpl.get("low_priv_enrollees") or ["Domain Users"]:
                    _add(str(p), f"ADCS:ESC1({tname})", "Tier-0: Domain Admins", confidence=conf_val, evidence_ref=ev_label)
        elif cid == "TIRAD-ADCS-003":
            for ace in ev.get("template_acls") or []:
                _add(str(ace.get("principal", "Domain Users")), f"ADCS:ESC4({ace.get('right', 'Write')})", "Tier-0: Domain Admins", confidence=conf_val, evidence_ref=ev_label)
        elif cid == "TIRAD-ADCS-004":
            for issue in ev.get("ca_issues") or []:
                _add("Low-Priv Domain Account", f"ADCS:CA({issue.get('ca', 'CA')})", "Tier-0: Domain Admins", confidence=conf_val, evidence_ref=ev_label)
        elif cid == "TIRAD-KRB-001":
            for acc in ev.get("exposed_spn_accounts") or []:
                if acc.get("privileged"):
                    acct_name = str(acc.get("account") or "svc_priv")
                    _add("Authenticated Domain User", "KerberoastRisk(SPN)", acct_name, confidence=conf_val, evidence_ref=ev_label)
                    _add(acct_name, "PrivilegedAccount", "Tier-0: Domain Admins", confidence=conf_val, evidence_ref=ev_label)
        elif cid == "TIRNET-NTLM-002":
            if ev.get("ldap_signing_or_cbt_gaps"):
                _add("Internal LAN Position", "NTLMRelay(LDAP/SMB)", "Tier-0: Domain Controllers", confidence=conf_val, evidence_ref=ev_label)
        elif cid == "TIRAD-GPO-002":
            _add("Authenticated Domain User", "SYSVOL:GPP(cpassword)", "Tier-0: Local Administrators", confidence=conf_val, evidence_ref=ev_label)

    return edges


def analyze_attack_paths(
    acl_graph: Optional[Dict[str, Any]],
    findings: List[Finding],
    max_depth: int = 6,
    max_paths: int = 30,
) -> Dict[str, Any]:
    """
    Compute shortest multi-hop privilege escalation paths to Tier-0 assets and
    identify chokepoint edges whose remediation breaks the most attack paths.
    """
    edges = _build_combined_edges(acl_graph, findings)
    adj: Dict[str, List[Tuple[str, str, str, str]]] = defaultdict(list)
    all_nodes: Set[str] = set()
    for e in edges:
        adj[e["source"]].append((e["relation"], e["target"], e["confidence"], e["evidence_ref"]))
        all_nodes.add(e["source"])
        all_nodes.add(e["target"])

    conf_rank = {"potential": 0, "probable": 1, "confirmed": 2}
    rank_label = {0: "potential", 1: "probable", 2: "confirmed"}
    start_nodes = sorted(n for n in all_nodes if not _is_tier0_node(n))
    paths: List[Dict[str, Any]] = []
    edge_hit_counter: Dict[Tuple[str, str, str], int] = defaultdict(int)

    for start in start_nodes:
        if len(paths) >= max_paths:
            break
        queue: deque[Tuple[str, List[Dict[str, str]]]] = deque([(start, [])])
        visited_local: Set[str] = {start}

        while queue and len(paths) < max_paths:
            curr, trail = queue.popleft()
            if len(trail) >= max_depth:
                continue
            for rel, nxt, e_conf, e_ref in adj.get(curr, []):
                step = {"source": curr, "relation": rel, "target": nxt, "confidence": e_conf, "evidence_ref": e_ref}
                new_trail = trail + [step]
                if _is_tier0_node(nxt):
                    min_rank = min(conf_rank.get(h["confidence"], 0) for h in new_trail)
                    paths.append({
                        "entry_principal": start,
                        "tier0_target": nxt,
                        "hop_count": len(new_trail),
                        "path_confidence": rank_label[min_rank],
                        "hops": new_trail,
                        "path_summary": " -> ".join([start] + [f"[{h['relation']}] {h['target']}" for h in new_trail]),
                    })
                    for h in new_trail:
                        edge_hit_counter[(h["source"], h["relation"], h["target"])] += 1
                    continue
                if nxt not in visited_local:
                    visited_local.add(nxt)
                    queue.append((nxt, new_trail))

    paths.sort(key=lambda p: (p["hop_count"], p["entry_principal"]))
    chokepoints = [
        {
            "source": src,
            "relation": rel,
            "target": dst,
            "paths_broken_if_remediated": cnt,
        }
        for (src, rel, dst), cnt in sorted(edge_hit_counter.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
    ]

    blast_radius = {
        "entry_principals_reaching_tier0": len({p["entry_principal"] for p in paths}),
        "tier0_targets_exposed": len({p["tier0_target"] for p in paths}),
        "shortest_hop_count": min((p["hop_count"] for p in paths), default=0),
    }

    confirmed_paths = sum(1 for p in paths if p.get("path_confidence") == "confirmed")
    return {
        "total_edges": len(edges),
        "tier0_path_count": len(paths),
        "confirmed_tier0_path_count": confirmed_paths,
        "potential_tier0_path_count": len(paths) - confirmed_paths,
        "blast_radius": blast_radius,
        "chokepoints": chokepoints,
        "paths": paths,
    }


def render_chokepoint_svg(analysis: Dict[str, Any]) -> str:
    """Render an offline, XSS-safe SVG summary of top Tier-0 remediation chokepoints."""
    chokes = (analysis or {}).get("chokepoints") or []
    if not chokes:
        return ""
    visible = chokes[:10]
    w = 880
    row_h = 46
    h = max(110, 48 + len(visible) * row_h)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'style="width:100%;max-width:{w}px;height:auto;background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;">',
        '<text x="16" y="26" font-family="Segoe UI,Arial,sans-serif" font-size="13" font-weight="700" fill="#0f172a">'
        "Tier-0 Attack-Path Chokepoints (Highest Remediation Leverage)</text>",
    ]
    for idx, c in enumerate(visible):
        y = 44 + idx * row_h
        src = html.escape(str(c["source"])[:26])
        rel = html.escape(str(c["relation"])[:26])
        dst = html.escape(str(c["target"])[:30])
        cnt = int(c["paths_broken_if_remediated"])
        parts.append(
            f'<rect x="16" y="{y}" width="848" height="34" rx="6" fill="#ffffff" stroke="#cbd5e1"/>'
            f'<text x="28" y="{y + 21}" font-family="Segoe UI,Arial,sans-serif" font-size="11" fill="#0f172a">'
            f"<b>{src}</b> --[{rel}]--&gt; <b>{dst}</b></text>"
            f'<rect x="730" y="{y + 6}" width="122" height="22" rx="4" fill="#fee2e2" stroke="#ef4444"/>'
            f'<text x="791" y="{y + 21}" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="10" font-weight="700" fill="#991b1b">'
            f"Breaks {cnt} path(s)</text>"
        )
    parts.append("</svg>")
    return "\n".join(parts)


def export_attack_path_artifacts(
    out_dir: Path,
    acl_graph: Optional[Dict[str, Any]],
    findings: List[Finding],
) -> Dict[str, Any]:
    analysis = analyze_attack_paths(acl_graph, findings)
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    json_p = out_p / "attack_paths.json"
    json_p.write_text(json.dumps(analysis, indent=2), encoding="utf-8")

    svg_text = render_chokepoint_svg(analysis)
    svg_p = out_p / "attack_paths_chokepoints.svg"
    if svg_text:
        svg_p.write_text(svg_text, encoding="utf-8")

    return {
        "analysis": analysis,
        "attack_paths_json": str(json_p),
        "chokepoint_svg": str(svg_p) if svg_text else None,
    }
