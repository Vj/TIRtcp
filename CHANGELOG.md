# Changelog - TIRtcp Platform

## [4.2.0] - 2026-12-03
### Added - Finding Validation, Evidence Intelligence, False Positive Governance, Advanced Risk Scoring & Remediation Verification (M21-M25)
- **M21 Finding Validation Engine** (`analyzer/core/finding_validator.py`): Independent detection-method validation, `confirmed`/`probable`/`potential` classification, cross-source & internal conflict detection, configurable stale-evidence detection (`--evidence-max-age-days`), and append-only validation history.
- **M22 Evidence Intelligence Engine** (`analyzer/core/evidence_intelligence.py`): Centralized content-addressed SHA-256 evidence repository (`--evidence-repo`), provenance tracking, finding-to-evidence mapping, integrity verification, and self-contained JSON/ZIP bundle export (`--export-evidence-zip`).
- **M23 False Positive Management** (`analyzer/core/false_positive_manager.py`): Exact & semantic duplicate detection, fail-closed suppression justification & assessor validation (`--strict-suppression`), time-bound suppression expiry, and automatic reopening when previously resolved findings reappear.
- **M24 Advanced Risk Scoring** (`analyzer/core/risk_scoring.py`, `config/tirnet_risk_model.yaml`): 7-factor contextual scoring combining asset criticality, CVSS, exploitability evidence, network exposure, validation confidence, business impact, and bounded compensating controls (`--compensating-controls`, `--risk-config`).
- **M25 Remediation Verification** (`analyzer/core/remediation_verifier.py`): Before-and-after reassessment verification, positive closure checks (distinguishing `VERIFIED_CLOSED` from `UNVERIFIED_ABSENCE`), residual risk quantification, and lifecycle tracking.
- **SQLite v3 Migration & Web UI Extensions** (`analyzer/core/tir_database.py`, `analyzer/integrations/tir_web_ui.py`): Added v3 tables (`finding_validation_history`, `evidence_repository`, `finding_evidence_map`, `finding_suppressions`, `finding_lifecycle`, `remediation_tracking`) and Bearer-protected `/api/runs/<id>/validation`, `/api/runs/<id>/evidence`, `/api/runs/<id>/remediation`, and `/api/lifecycle` endpoints, plus standalone `--verify-seal` CLI mode.

## [4.1.0] - 2026-12-03
### Added - Multi-Hop AD Attack-Path Chokepoints, Policy-as-Code Gate & Evidence Sealing
- Multi-hop BFS Tier-0 Attack-Path & Chokepoint engine (`analyzer/modules/tirad/attack_path_engine.py`) synthesizing ACLs, ADCS ESC1-ESC8, privileged SPNs, NTLM relay, and GPP findings into blast-radius metrics and offline SVG chokepoint visuals.
- Policy-as-Code compliance gate (`analyzer/core/policy_gate.py`, `config/tirnet_policy_gate.yaml`) with named `baseline_audit`, `strict_production`, and `bfsi_regulated` thresholds.
- Cryptographic engagement directory sealing (`analyzer/core/workspace_seal.py`) generating and verifying `SEAL_MANIFEST.json` (`SHA-256` + optional `HMAC-SHA256`) for tamper-evident audit delivery.

## [4.0.0] - 2026-12-03
### Added - Local Web Workbench, SIEM CEF/SARIF v2.1.0 & SOAR Webhook Connectors
- Loopback-only offline Web Workbench & Bearer-protected REST API (`analyzer/integrations/tir_web_ui.py`) browsing SQLite runs, findings, compliance controls, deltas, and live CEF/SARIF downloads.
- Enterprise SIEM/SOAR integration (`analyzer/integrations/siem_exporter.py`): ArcSight/Splunk/Sentinel CEF v0 export, CI-ready SARIF v2.1.0 export, and threshold-gated Webhook alerts with secret scrubbing.

## [3.9.0] - 2026-12-03
### Added - SQLite Engagement History Store, Schema Migrations & Trend Dashboard
- Versioned SQLite database & idempotent migration engine (`analyzer/core/tir_database.py`, v1->v2) tracking engagements, discovered assets, findings, compliance control hits, and audit events.
- Cross-run remediation velocity comparison (`compare_latest_runs`) and offline SVG score-trend dashboard (`tirnet_trend_dashboard.html`) wired via `--history-db`.

## [3.8.0] - 2026-12-03
### Added - Offline Local Ollama AI Triage & Executive Synthesis
- Loopback-restricted local Ollama triage engine (`analyzer/modules/tirnet/ollama_triage.py`) with pre-prompt secret scrubbing and deterministic offline fallback.
- Executive HTML/PDF/JSON triage narrative & attack-chain card triggered via `--ai-triage`, `--ollama-url`, and `--ollama-model`.

## [3.7.0] - 2026-12-03
### Added - ADCS Posture (ESC1-ESC8), SYSVOL/GPO Parser & Zero-RSAT Live ADSI Collector
- Read-only ADCS audit (`analyzer/modules/tirad/adcs_audit.py`) detecting ESC1, ESC2/ESC3, ESC4, ESC6/ESC7, and ESC8.
- UTF-16LE/UTF-8 SYSVOL `GptTmpl.inf` security baseline parser and MS14-025 GPP `cpassword` detector (`analyzer/modules/tirad/gpo_sysvol_audit.py`) via `--tirad-sysvol-dir`.
- Zero-RSAT Windows `.NET ADSI` read-only live domain collector (`analyzer/modules/tirad/live_ad_collector.py`).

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
