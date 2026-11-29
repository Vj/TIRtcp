#!/usr/bin/env python3
"""AI-assisted test-case generation for TIRtcp (rules, plan, mutate modes)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import textwrap
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

LLM = Callable[[str, str], str]
MAX_CASES, MAX_CODE = 12, 1500
SECRET_MASK = [
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key)(\"?\s*[:=]\s*\"?)[^\s\",]{6,}"),
]


def mask(text: str) -> str:
    for rx in SECRET_MASK:
        text = rx.sub(lambda m: (m.group(1) + m.group(2) + "***") if m.lastindex and m.lastindex >= 2 else "***REDACTED***", text)
    return text


@dataclass
class Rule:
    rid: str
    title: str
    regex: "re.Pattern[str]"
    exts: Optional[set]
    module: str
    getter: str


def load_rules(rule_set: str) -> Dict[str, Rule]:
    out: Dict[str, Rule] = {}
    if rule_set == "ai":
        from analyzer.modules.static_audit.ai_code_risk_audit import CONTENT_RULES
        for rid, title, rx, exts, *_ in CONTENT_RULES:
            out[rid] = Rule(rid, title, rx, exts, "analyzer.modules.static_audit.ai_code_risk_audit", f'next(r for r in CONTENT_RULES if r[0] == "{rid}")[2]')
    elif rule_set == "secrets":
        from analyzer.modules.static_audit.string_intel import SECRET_PATTERNS
        for i, (label, rx, _sev) in enumerate(SECRET_PATTERNS):
            rid = re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")[:40]
            out[rid] = Rule(rid, label, rx, None, "analyzer.modules.static_audit.string_intel", f"SECRET_PATTERNS[{i}][1]")
    else:
        raise SystemExit(f"unknown rule set {rule_set!r} (ai|secrets)")
    return out


def rule_hits(rule: Rule, code: str, ext: str = "") -> bool:
    if rule.exts and ext and ext.lower() not in rule.exts:
        return False
    return bool(rule.regex.search(code))


def mutations(code: str) -> List[Tuple[str, str]]:
    m: List[Tuple[str, str]] = [
        ("extra-whitespace", re.sub(r"\s*([=:])\s*", r" \1  ", code)),
        ("swap-quotes", code.replace('"', "\x00").replace("'", '"').replace("\x00", "'")),
        ("line-split", re.sub(r"\(", "(\n    ", code, count=1)),
        ("leading-comment", "# generated helper\n" + code),
        ("tab-indent", "\t" + code.replace("\n", "\n\t")),
    ]
    return [(n, c) for n, c in m if c != code]


@dataclass
class Evaluation:
    rule: str
    tp: List[Dict[str, str]] = field(default_factory=list)
    fn: List[Dict[str, str]] = field(default_factory=list)
    tn: List[Dict[str, str]] = field(default_factory=list)
    fp: List[Dict[str, str]] = field(default_factory=list)
    evasion_missed: List[Dict[str, str]] = field(default_factory=list)
    evasion_caught: List[Dict[str, str]] = field(default_factory=list)
    mutation_gaps: List[Dict[str, str]] = field(default_factory=list)

    def metrics(self) -> Dict[str, Any]:
        pos, neg = len(self.tp) + len(self.fn), len(self.tn) + len(self.fp)
        return {
            "rule": self.rule,
            "recall": round(len(self.tp) / pos, 2) if pos else None,
            "false_positive_rate": round(len(self.fp) / neg, 2) if neg else None,
            "positives": pos,
            "negatives": neg,
            "evasions_missed": len(self.evasion_missed),
            "mutation_gaps": len(self.mutation_gaps),
        }


def evaluate(rule: Rule, positives, negatives, evasions) -> Evaluation:
    ev = Evaluation(rule.rid)
    for c in positives:
        (ev.tp if rule_hits(rule, c["code"], c["ext"]) else ev.fn).append(c)
    for c in negatives:
        (ev.fp if rule_hits(rule, c["code"], c["ext"]) else ev.tn).append(c)
    for c in evasions:
        (ev.evasion_caught if rule_hits(rule, c["code"], c["ext"]) else ev.evasion_missed).append(c)
    for c in ev.tp:
        for name, mut in mutations(c["code"]):
            if not rule_hits(rule, mut, c["ext"]):
                ev.mutation_gaps.append({"code": mut, "ext": c["ext"], "why": f"mutation '{name}' missed"})
    return ev


def build_plan(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    plan: List[Dict[str, Any]] = []
    leads = [
        f for f in report.get("findings", [])
        if f.get("status") == "Manual Required"
        or (f.get("status") == "Observation" and str(f.get("severity", "")).lower() != "info")
    ]
    for i, f in enumerate(leads, 1):
        pb = f.get("manual_playbook") or {}
        steps = pb.get("steps") or ["Reproduce the finding in lab VM", "Capture HTTP/Procmon evidence", "Verify remediation"]
        plan.append({
            "id": f"TC-{i:03d}-{f.get('check_id', 'TCP')}",
            "source_finding": f.get("title", ""),
            "objective": pb.get("objective") or str(f.get("summary", ""))[:160],
            "steps": steps,
            "expected_secure_result": f.get("remediation") or "Attack fails and no sensitive data is exposed.",
        })
    return plan


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("rules", "plan", "mutate"):
        p = sub.add_parser(name)
        p.add_argument("--out", type=Path, default=Path("ai_testgen_out"))
        if name in ("rules", "mutate"):
            p.add_argument("--rule-set", choices=["ai", "secrets"], default="ai")
            p.add_argument("--rule")
            p.add_argument("--seed", action="append", default=[])
        if name == "plan":
            p.add_argument("--report", type=Path, required=True)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)

    if a.cmd == "plan":
        report = json.loads(a.report.read_text(encoding="utf-8"))
        plan = build_plan(report)
        (a.out / "testplan.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
        print(f"{len(plan)} test case(s) -> {a.out / 'testplan.json'}")
        return 0

    rules = load_rules(a.rule_set)
    chosen = [rules[a.rule]] if a.rule else list(rules.values())
    for rule in chosen:
        seeds = [{"code": s, "ext": ".py", "why": "seed"} for s in a.seed]
        ev = evaluate(rule, seeds, [], [])
        m = ev.metrics()
        print(f"{rule.rid:<22} recall={m['recall']} mutation_gaps={m['mutation_gaps']}")
        (a.out / f"{rule.rid}.json").write_text(json.dumps({"metrics": m, "mutation_gaps": ev.mutation_gaps}, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
