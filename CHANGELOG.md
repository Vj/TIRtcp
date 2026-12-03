# Changelog — TIRtcp Platform

## [3.6.0] - 2026-12-03
### Added — TIRnet (Internal Network) & TIRad (Active Directory) Integrated Modules
- **Core Security & Governance:** Windows DPAPI-backed `CredentialVault` (`analyzer/core/credential_vault.py`) with zero-plaintext log/evidence redaction; reusable client assessment profiles (`config/tirnet_profiles.yaml`); CIDR allowlist/denylist guardrails; resumable host checkpoints; false-positive triage; remediation verification diffing; signed offline update package verification.
- **TIRnet Engines (`analyzer/modules/tirnet/`):** Parallel CIDR/host/port/banner discovery with asset criticality tagging; raw SMBv1 and SMB2/3 signing/encryption/share audits; multi-host internal TLS 1.0–1.3 and X.509 checks; strictly passive/config NTLM policy and SMB+LDAP relay correlation; live & offline RDP NLA, MSSQL TDS Pre-Login, WinRM, and DNS recursion posture checks; build/KB-aware CVE and OS End-of-Life assessment.
- **TIRad Engines (`analyzer/modules/tirad/`):** LDAP/LDAPS signing, Channel Binding (CBT), anonymous/simple bind, and cert validation; read-only Kerberos SPN (Kerberoasting), AS-REP, and weak encryption type checks; Active Directory posture (functional levels, password/lockout policies, privileged groups, stale accounts, delegation, trusts, GPOs); AD ACL analysis (`GenericAll`, `WriteDACL`, `WriteOwner`, `GenericWrite`, `ForceChangePassword`) with nested-group resolution and confirmed-vs-potential path separation.
- **Reporting & Compliance:** Externalized mapping database (`config/tirnet_tirad_compliance_map.yaml`) covering ISO/IEC 27001:2022, CIS Controls v8, CIS Windows Server Benchmark, NIST CSF 2.0, NIST SP 800-53, and Microsoft Security Baselines; 0–100 security posture scoring; Authenticated-vs-Unauthenticated comparison; dual Executive & Technical HTML/PDF/JSON/CSV reports with XSS-safe offline AD Attack-Path SVG.
- **Offline Air-Gapped Collector & Docs:** PowerShell 5.1-compatible read-only collector (`scripts/collect_ad_offline.ps1`) and acceptance documentation under `docs/`.

## [3.5.5] - 2026-12-03
### Added — Testbed 1 & Testbed 2 Gap Closure
- Hardened local HTTP/API posture auditing (`local_http_posture.py`): brute-force latency checks, username enumeration, server-side password-length bypass, 2-account token entropy/prefix analysis, logout Bearer replay, CORS reflection, and 2 MB login payload handling.
- Playwright browser session audit (`scripts/browser_session_audit.py`) with `--browser-audit-json` ingestion and embedded base64 PoC screenshots in HTML/PDF reports.
- Container runtime posture (`docker_runtime_posture.py`), Windows Public firewall exposure (`win_firewall_exposure.py`), and deep Android companion APK + pure-Python ELF `.so` hardening audit (`apk_deep_audit.py`).
