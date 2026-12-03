from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

CPASSWORD_RE = re.compile(r'cpassword\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
USERNAME_RE = re.compile(r'(?:userName|accountName|runAs)\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)


def _read_windows_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def parse_gpt_tmpl_inf(text: str) -> Dict[str, str]:
    """Parse key=value settings from a Windows Group Policy GptTmpl.inf file."""
    parsed: Dict[str, str] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith((";", "#", "[")):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            parsed[k.strip().lower()] = v.strip()
    return parsed


def _extract_reg_int(val: str) -> Optional[int]:
    # GptTmpl.inf registry format is typically "4,2" (REG_DWORD, value)
    parts = [p.strip().strip('"') for p in val.split(",")]
    cand = parts[-1] if parts else ""
    try:
        return int(cand)
    except ValueError:
        return None


def audit_gpo_and_sysvol(
    ad_data: Dict[str, Any],
    sysvol_dir: Optional[Path] = None,
) -> List[Finding]:
    """
    Analyze Windows GPO GptTmpl.inf security templates and Group Policy Preferences XML files
    from either a local offline SYSVOL directory or inline ad_data snapshots.
    """
    findings: List[Finding] = []
    ts = datetime.now(timezone.utc).isoformat()
    domain = str(ad_data.get("domain") or "unknown.domain")

    inf_sources: List[tuple[str, str]] = []
    xml_sources: List[tuple[str, str]] = []

    for item in ad_data.get("gpo_inf_files") or []:
        if isinstance(item, dict) and item.get("content"):
            inf_sources.append((str(item.get("name") or "GptTmpl.inf"), str(item["content"])))

    for item in ad_data.get("gpo_xml_files") or []:
        if isinstance(item, dict) and item.get("content"):
            xml_sources.append((str(item.get("name") or "Preferences.xml"), str(item["content"])))

    if sysvol_dir and Path(sysvol_dir).exists():
        base = Path(sysvol_dir)
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            low = p.name.lower()
            rel = p.relative_to(base).as_posix()
            if low == "gpttmpl.inf":
                inf_sources.append((rel, _read_windows_text(p)))
            elif p.suffix.lower() == ".xml":
                xml_sources.append((rel, _read_windows_text(p)))

    if not inf_sources and not xml_sources:
        return findings

    # 1. Inspect GptTmpl.inf Security Settings
    gpo_gaps: List[Dict[str, Any]] = []
    for src_name, content in inf_sources:
        kv = parse_gpt_tmpl_inf(content)
        if "minimumpasswordlength" in kv:
            val = _extract_reg_int(kv["minimumpasswordlength"])
            if val is not None and val < 12:
                gpo_gaps.append({"source": src_name, "setting": "MinimumPasswordLength", "actual": val, "expected": ">= 12"})
        if "lockoutbadcount" in kv:
            val = _extract_reg_int(kv["lockoutbadcount"])
            if val is not None and (val == 0 or val > 10):
                gpo_gaps.append({"source": src_name, "setting": "LockoutBadCount", "actual": val, "expected": "1..10"})
        if "cleartextpassword" in kv and _extract_reg_int(kv["cleartextpassword"]) == 1:
            gpo_gaps.append({"source": src_name, "setting": "ClearTextPassword", "actual": 1, "expected": 0})
        if "enableguestaccount" in kv and _extract_reg_int(kv["enableguestaccount"]) == 1:
            gpo_gaps.append({"source": src_name, "setting": "EnableGuestAccount", "actual": 1, "expected": 0})

        for k, v in kv.items():
            num = _extract_reg_int(v)
            if num is None:
                continue
            if "lmcompatibilitylevel" in k and num < 5:
                gpo_gaps.append({"source": src_name, "setting": "LmCompatibilityLevel", "actual": num, "expected": 5})
            elif "lanmanserver\\parameters\\requiresecuritysignature" in k and num == 0:
                gpo_gaps.append({"source": src_name, "setting": "SMB Server RequireSecuritySignature", "actual": 0, "expected": 1})
            elif "ntds\\parameters\\ldapserverintegrity" in k and num < 2:
                gpo_gaps.append({"source": src_name, "setting": "LDAPServerIntegrity", "actual": num, "expected": 2})

    if gpo_gaps:
        findings.append(
            Finding(
                check_id="TIRAD-GPO-001",
                title="Insecure Group Policy Security Template (GptTmpl.inf) Settings Identified",
                category="TIRad Group Policy & SYSVOL",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH if any(g["setting"] in ("ClearTextPassword", "LmCompatibilityLevel", "LDAPServerIntegrity") for g in gpo_gaps) else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Parsed {len(inf_sources)} GptTmpl.inf file(s) in '{domain}' and identified {len(gpo_gaps)} baseline security gap(s) (CWE-16).",
                evidence={"domain": domain, "gpo_gaps": gpo_gaps[:30], "cwe": "CWE-16", "cvss": 7.2, "timestamp_utc": ts},
                remediation="Harden Default Domain and Domain Controller GPOs to enforce password >= 12, lockout <= 5, LmCompatibilityLevel=5, SMB signing, and LDAP signing.",
            )
        )
    elif inf_sources:
        findings.append(
            Finding(
                check_id="TIRAD-GPO-001",
                title="GPO Security Templates (GptTmpl.inf) Meet Baseline",
                category="TIRad Group Policy & SYSVOL",
                status=FindingStatus.VERIFIED_PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=f"Audited {len(inf_sources)} GptTmpl.inf file(s) in '{domain}'; all evaluated baseline controls passed.",
                evidence={"domain": domain, "files_audited": len(inf_sources), "timestamp_utc": ts},
            )
        )

    # 2. Legacy Group Policy Preferences (GPP) cpassword Exposure (MS14-025)
    gpp_hits: List[Dict[str, Any]] = []
    for src_name, content in xml_sources:
        matches = CPASSWORD_RE.findall(content)
        if matches:
            users = USERNAME_RE.findall(content)
            gpp_hits.append({
                "file": src_name,
                "cpassword_occurrences": len(matches),
                "referenced_accounts": users[:5],
                "cpassword_redacted": True,
            })

    if gpp_hits:
        findings.append(
            Finding(
                check_id="TIRAD-GPO-002",
                title="Legacy Group Policy Preferences (GPP) Encrypted Password (cpassword) Found in SYSVOL",
                category="TIRad Group Policy & SYSVOL",
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_asset=domain,
                summary=(
                    f"Detected {len(gpp_hits)} SYSVOL XML file(s) containing MS14-025 GPP 'cpassword' attributes "
                    "(encrypted with a publicly known static AES key; values strictly redacted) (CWE-321)."
                ),
                evidence={"domain": domain, "gpp_files": gpp_hits[:20], "cve": "CVE-2014-1812", "cwe": "CWE-321", "cvss": 9.1, "timestamp_utc": ts},
                remediation="Delete all legacy GPP XML files containing cpassword from SYSVOL, rotate every exposed account password immediately, and deploy Windows LAPS.",
            )
        )

    return findings
