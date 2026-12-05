# TIRtcp — Release Notes & Version History

**Current Official Production Release Candidate:** **TIRtcp Version `1.0.0`** (`v1.0.0-rc1` / `prod-v1.0.0`)  
**Internal Engine Lineage:** `4.5.0` *(Preserving full development history from `v1.0.0` prototype through `v4.5.0` M50 hardening)*  
**Release Date:** 2026-12-05  

---

## 1. What Is New in TIRtcp `1.0.0` (Consolidated Production Release)

TIRtcp `1.0.0` consolidates all four thick-client analysis phases (`TC-01`–`TC-12`) and all 50 TIRnet/TIRad/Enterprise/Product-Security capabilities (`M1`–`M50`) into a single, verified, production-packaged Windows cybersecurity assessment platform:

### Consolidated Capabilities Available Now
- **Unified Single CLI & Portable Windows Bundle:** Run every module via `dist\TIRtcp_win64\tirtcp.exe` (or `python -m analyzer.tirtcp`) plus air-gapped target host collector `tirtcp-collector.exe` and AD collector `scripts\collect_ad_offline.ps1`.
- **Thick-Client Security (Phases 0–4):** PE/ASLR/DEP/CFG/CET hardening, offline PKCS#7 Authenticode provenance, `.NET`/Electron `app.asar`/Qt `.rcc`/Companion APK auditing, secret/token scanning, offline OSV/KEV/EPSS SCA, Procmon DLL hijacking, PCAP wire dissectors (HTTP, MSSQL TDS, PostgreSQL, MQTT, HTTP/2/gRPC), offline host ACL/SDDL & firewall checks, and `--authorized`-gated memory dump & Frida hook auditing.
- **TIRnet & TIRad Infrastructure & AD Audits (`M1–M13`, `M18`, `M26–M33`):** Network discovery, SMB, internal TLS, passive NTLM relay correlation, LDAP/LDAPS, read-only Kerberos SPN/AS-REP, AD posture, AD ACL Tier-0 privilege engine, ADCS ESC1–ESC16, SYSVOL/GPO deep parsing, Multi-Hop Tier-0 Attack-Path chokepoint graphs (with edge confidence scoring), Entra Hybrid Identity (`M26`), Identity Lifecycle (`M28`), Windows Endpoint Baseline (`M29`), Network Segmentation (`M30`), Advanced DNS (`M31`), Remote Management (`M32`), and Database/Middleware hardening (`M33`).
- **Governance, Intelligence & Enterprise Ops (`M14–M17`, `M19–M25`, `M34–M50`):** Finding Validation Engine (`M21`), Content-Addressed SHA-256 Evidence Repository & ZIP export (`M22`), False Positive expiry & auto-reopening (`M23`), 7-Factor Risk Scoring (`M24`), Remediation Verification (`M25`), Multi-Client RBAC & Asset Inventory (`M34–M36`), Approval Workflows & Schedules (`M37–M38`), Distributed Worker Sharding (`M39`), Threat Intel (`M40`), Expanded SIEM CEF/SARIF/LEEF v2.0/OCSF & Jira/ServiceNow/GitHub Ticketing (`M41`), `/api/v1/*` Loopback Web Workbench (`M17`, `M42`), SQLite WAL DB Backup & Restoration (`M43`), Self-Security & CycloneDX SBOM (`M44`), Fail-Closed Policy-as-Code Gates (`M19`, `M47`), Cryptographic Workspace Sealing (`M20`, `M48`), and Prompt-Injection-Hardened Offline Ollama Triage (`M14`, `M49`).

### Consolidation & Stability Fixes Included in `1.0.0`
1. Single authoritative `__version__ = "1.0.0"` in `analyzer/__init__.py` synchronized across CLI, JSON/HTML/SARIF reports, SIEM CEF headers, Web UI, Release Manifests, and CycloneDX SBOM.
2. Fixed dead recursive `phase1_stages` block in `analyzer/tirtcp.py` (`_build_extended_phase1_stages()` with `--stage-timeout`) and restored 10 missing extended Phase 1 module imports.
3. Fixed non-PEP 508 Playwright lines in `requirements.txt` and added missing `pefile>=2023.2.7` in `pyproject.toml`.
4. Enabled SQLite `WAL` mode + `busy_timeout=5000` in `tir_database.py` and added automatic pre-seal WAL checkpointing in `workspace_seal.py`.
5. Eliminated all `24` blind `except Exception: pass` handlers across `analyzer/` and tightened `scripts/code_hygiene_check.py` to enforce zero blind handlers.
6. Removed root development scratch files (`error.txt`, `root.txt`, personal `.ps1`, duplicate `collect_host.spec`), merged duplicate `wire_dissectors.py`, and consolidated 7 legacy `verify_v*.ps1` scripts into `scripts/verify_release_acceptance.ps1`.

---

## 2. Planned Features (Not Implemented in `1.0.0`)

- **Interactive Windows `.msi` / NSIS Installer GUI:** `v1.0.0` installs cleanly via portable `dist\TIRtcp_win64\` ZIP/folder extraction, `scripts\deploy_and_recover.ps1`, or clean Python `.venv`.

---

## 3. Known Limitations

1. **Independent Third-Party UAT Pending Sign-Off:** All `107` automated tests, AST self-security checks, clean-install checks, and offline sample workflows passed internally; final Release Candidate (`v1.0.0-rc1`) sign-off awaits independent third-party testing and controlled live Active Directory lab validation.
2. **Windows-Native Checks on Linux Runners:** Live Windows Registry, DPAPI Vault, and `icacls`/SDDL inspection require a Windows assessment host or pre-collected offline collector bundles (`collector/collect_host.py` / `scripts/collect_ad_offline.ps1`).
3. **Air-Gapped Threat Intel:** Live NVD/OSV API updates require outbound HTTPS; offline operations rely on `config/offline_vulns.json` and signed offline update bundles (`scripts/package_offline_update.py`).

---

## 4. Historical Engine Lineage (Retained Development Milestones)

| Engine Milestone | Date | Summary |
|---|---|---|
| `v4.5.0` | 2026-12-05 | Added M43–M50: SQLite Backup/Restore, Self-Security, SBOM, Signing, Reproducibility, Attack-Path Confidence, Fail-Closed Gates, Prompt-Injection Guard. |
| `v4.4.0` | 2026-12-05 | Added M34–M42: Multi-Client RBAC, Asset Inventory, Workflows, Schedules, Distributed Sharding, Threat Intel, LEEF/OCSF SIEM, Ticketing, `/api/v1/*` REST API. |
| `v4.3.0` | 2026-12-05 | Added M26–M33: Entra Hybrid, ADCS ESC9–16, Identity Lifecycle, Endpoint Baseline, Segmentation, DNS, Remote Management, DB & Middleware. |
| `v4.2.0` | 2026-12-03 | Added M21–M25: Finding Validator, SHA-256 Evidence Engine, False Positive Governance, 7-Factor Risk Scoring, Remediation Verification. |
| `v4.1.0` | 2026-12-03 | Multi-Hop AD Attack-Path Engine, Policy-as-Code Gate (`M19`), Workspace Sealing (`M20`). |
| `v3.8.0–v4.0.0` | 2026-12-03 | Offline Local Ollama Triage (`M14`), SQLite History DB (`M15`), CEF/SARIF/Webhooks (`M16`), Loopback Web Workbench (`M17`). |
| `v3.5.0–v3.7.0` | 2026-12-02 | TIRnet & TIRad foundation (`M1–M13`), ADCS ESC1–ESC8, SYSVOL/GPO parser, DPAPI vault. |
| `v1.0.0–v3.4.0` | 2025–2026 | Thick-client 4-Phase static, PE/ASAR/PCAP/Procmon/Frida/Memory auditing foundation. |
