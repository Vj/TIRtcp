# Changelog - TIRtcp Platform

## [1.0.0] - 2026-12-05
### Production Consolidation & Official Release Candidate (`v1.0.0-rc1` / `prod-v1.0.0`, Engine Lineage `4.5.0`)
- **Authoritative Version Unification**: Created `analyzer/__init__.py` (`__version__ = "1.0.0"`, `ENGINE_LINEAGE = "4.5.0"`), unified across `pyproject.toml`, `schema.py`, `siem_exporter.py`, `tir_web_ui.py`, `product_security.py`, and `sbom_exporter.py`.
- **Orchestrator & Schema Consolidation (`analyzer/tirtcp.py`, `analyzer/core/schema.py`)**: Fixed dead recursive `phase1_stages` block via `_build_extended_phase1_stages()` with `--stage-timeout` and restored all 10 extended Phase 1 module imports; deduplicated `timestamp_utc`, `to_dict`, and `ROOT_CAUSE_PATTERNS` in `schema.py`; consolidated `wire_dissectors.py` into `analyzer/modules/network_protocol/wire_dissectors.py` with compatibility shim.
- **SQLite Concurrency & Seal Reliability**: Enabled `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, and `PRAGMA busy_timeout=5000` in `tir_database.py`; added pre-seal WAL checkpoint (`PRAGMA wal_checkpoint(TRUNCATE)`) and transient `-wal`/`-shm` exclusion in `workspace_seal.py`.
- **Dependency, Spec & Repository Cleanup**: Fixed `requirements.txt` PEP 508 compliance and added `pefile>=2023.2.7` in `pyproject.toml`; updated `scripts/build_release.ps1` to invoke `tirtcp.spec` and `tirtcp-collector.spec`; removed root scratch/personal files and archived historical `verify_v360..v450` scripts into `scripts/archive/`.
- **Zero Blind Exception Handlers (`scripts/code_hygiene_check.py`)**: Replaced all `24` blind `except Exception: pass` blocks across `analyzer/` with structured debug telemetry logging and tightened `code_hygiene_check.py` to fail on any blind handler.
- **Release Documentation & Training Suite**: Added `docs/ARCHITECTURE_V1.md`, `docs/MASTER_FEATURE_MATRIX_V1.md`, `docs/CONSOLIDATION_RECORD_V1.md`, `docs/RELEASE_ROLLBACK_V1.md`, `docs/THIRD_PARTY_SBOM.cdx.json`, `scripts/verify_release_acceptance.ps1`, and the complete `TIRtcp_Documentation/` operational manual suite.

## [4.5.0] - 2026-12-05
### Added - Product Security, Reliability & Hardened Existing Capabilities (M43-M50)
- **M43 SQLite Backup & Restoration** (`analyzer/core/tir_database.py`): Online SQLite `backup_database()` and integrity/SHA-256/HMAC-verified `restore_database()` via `--backup-db` and `--restore-db`.
- **M44–M45 Product Security, SBOM, Signing, Reproducibility & Windows Recovery** (`analyzer/core/product_security.py`, `scripts/deploy_and_recover.ps1`): Self-security assessment (`--self-security-check`), CycloneDX 1.5 dependency SBOM (`--platform-sbom`), signed release manifest generation/verification, deterministic reproducible archive validation, and 250-finding pipeline performance benchmark.
- **M46 AD Attack-Path Confidence & Evidence** (`analyzer/modules/tirad/attack_path_engine.py`): Per-edge `confidence` & `evidence_ref` metadata, path-level `path_confidence`, and separate `confirmed_tier0_path_count` vs `potential_tier0_path_count`.
- **M47–M50 Security Hardening**: Fail-closed Policy-as-Code enforcement (`policy_gate.py`), Workspace Seal path-traversal & HMAC-strip protection (`workspace_seal.py`), Ollama prompt-injection filtering (`ollama_triage.py`), Web API rate limiting + CSP + fail-closed `require_auth` (`tir_web_ui.py`), and offline update mandatory-HMAC + anti-downgrade enforcement (`governance_and_profiles.py`).

## [4.4.0] - 2026-12-05
### Added - Enterprise Capabilities & Integrations (M34-M42)
- **M34–M36 Multi-Client Management, RBAC & Centralized Asset Inventory** (`analyzer/core/enterprise_manager.py`, SQLite v4): Tenant-isolated client engagements (`--client-id`), multi-principal token RBAC with tenant scoping, and cross-run centralized `asset_inventory`.
- **M37–M38 Assessment Workflow & Scheduled Assessments** (`analyzer/core/enterprise_workflow.py`): Validated `DRAFT -> SCOPED -> IN_PROGRESS -> EVIDENCE_REVIEW -> APPROVED -> ARCHIVED` workflow state machine with RBAC approvals and recurring schedule registry + Windows `schtasks` preview.
- **M39 Distributed Assessment Support** (`analyzer/core/distributed_coordinator.py`): Distributed worker registry, target shard planner, and SHA-256 integrity-verified result aggregator (`--worker-result`).
- **M40 Threat Intelligence Integration** (`analyzer/modules/online_intel/threat_intel_feed.py`, `config/threat_intel_sample.json`): Offline-first CISA KEV, EPSS, IOC, and ATT&CK correlation feeding M24 risk scoring (`--threat-intel-json`).
- **M41 Expanded SIEM & Ticketing** (`analyzer/integrations/siem_exporter.py`, `analyzer/integrations/ticketing_connector.py`): Added IBM QRadar **LEEF v2.0** and **OCSF** exports plus Jira/ServiceNow/GitHub ticket payload generator & retry dispatcher (`--ticket-export`).
- **M42 Versioned REST APIs (`/api/v1/*`)** (`analyzer/integrations/tir_web_ui.py`): RBAC & tenant-enforced `/api/v1/` GET/POST routes for runs, clients, assets, workflows, schedules, distributed tasks, and SIEM exports.

## [4.3.0] - 2026-12-05
### Added - Advanced Assessment Modules (M26-M33)
- **M26 Entra ID & Hybrid Identity Security** (`analyzer/modules/tirad/entra_hybrid_audit.py`): Seamless SSO (`AZUREADSSOACC`) key age/PHS checks, Entra Connect Tier-0 isolation, Conditional Access & legacy auth posture, and over-privileged Enterprise App/Service Principal checks (`--entra-snapshot-json`).
- **M27 Advanced ADCS Assessment** (`analyzer/modules/tirad/adcs_advanced_audit.py`): Read-only ESC9/ESC10 weak certificate mapping, ESC11 ICPR RPC encryption, ESC13/ESC14 issuance policy & explicit mapping, ESC15/ESC16 Schema v1 & disabled security extension, and CA crypto/audit hygiene.
- **M28 Identity Lifecycle Assessment** (`analyzer/modules/tirad/identity_lifecycle_audit.py`): Active offboarded/leaver accounts, non-expiring or stale passwords, orphaned `adminCount=1` & unmanaged non-gMSA service accounts, and standing privilege/access recertification gaps.
- **M29 Windows Endpoint Security Baseline** (`analyzer/modules/tirnet/windows_endpoint_baseline.py`): LSASS `RunAsPPL`, Credential Guard, WDigest, Defender Tamper Protection, ASR, BitLocker, LAPS, AppLocker/WDAC, ScriptBlock logging, AMSI, and DC Print Spooler checks.
- **M30 Network Segmentation Assessment** (`analyzer/modules/tirnet/network_segmentation_audit.py`): Tier-0/DC boundary reachability, east-west endpoint lateral-movement mesh exposure, and wildcard firewall ACL checks (`--segmentation-json`).
- **M31 Advanced DNS Security** (`analyzer/modules/tirnet/dns_security_audit.py`): DNSSEC signing/validation, insecure dynamic updates & ADIDNS wildcard/ACL checks, LLMNR/NBT-NS/mDNS poisoning exposure, DnsAdmins Tier-0 hygiene, and RRL/analytical logging.
- **M32 Windows Remote Management Security** (`analyzer/modules/tirnet/remote_mgmt_audit.py`): WinRM CredSSP/Digest/TrustedHosts/CBT, PowerShell JEA & DCOM KB5004442 integrity enforcement, RDP Credential Guard/SecurityLayer/shadowing, and Windows OpenSSH hardening.
- **M33 Database & Middleware Security** (`analyzer/modules/tirnet/db_middleware_audit.py`): Relational DB (MSSQL/PostgreSQL/MySQL/Oracle) TLS/xp_cmdshell/trust auth/TDE/auditing, Redis/RabbitMQ/Kafka auth & SASL/TLS, and IIS/Tomcat/Nginx/JMX middleware exposure checks.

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
