# TIRtcp v1.0.0 — Master Feature Implementation & Coverage Matrix

**Product:** TIRtcp  
**Version:** `1.0.0` (Internal Engine Lineage: `4.5.0`)  
**Total Capabilities Catalogued:** `62` Implemented & Verified Feature Domains (`TC-01`–`TC-12` Thick-Client Phases 0–4 + `M1`–`M50` TIRnet/TIRad/Enterprise/Product Security) + `1` Explicitly Marked Planned Item (`TC-PLAN-01`).

> [!IMPORTANT]
> Classification codes follow the production release standard:
> 1. **Implemented and verified**
> 2. **Implemented but requires correction** *(0 in consolidated v1.0.0)*
> 3. **Partially implemented** *(0 in consolidated v1.0.0)*
> 4. **Planned but not implemented** *(explicitly separated below)*
> 5. **Deprecated or removed** *(archived or superseded duplicates recorded in `CONSOLIDATION_RECORD_V1.md`)*

---

## Part A — Thick-Client Security & Compliance Domains (Phases 0–4)

| Feature ID | Feature Name | Origin Phase | Authoritative Module(s) | Key Dependencies | Integration Status | Unit Test | Integration Test | Security Test | Regression Test | Final Status |
|---|---|---|---|---|---|---|---|---|---|---|
| **TC-01** | CLI Orchestrator, Scope Allowlist & Auth Gate | Phases 0–4 | `analyzer/tirtcp.py`, `core/auth_gate.py`, `core/scope.py`, `core/context.py` | Python 3.10+, PyYAML | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-02** | PE Header, UAC Manifest & Binary Hardening (ASLR/DEP/CFG/CET/SafeSEH) | Phases 0–1 | `static_audit/pe_profile.py`, `static_audit/binary_hardening.py` | `pefile` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-03** | Offline Authenticode PKCS#7 & Provenance Verification | Phases 0–1 | `static_audit/authenticode_offline.py`, `static_audit/signature_audit.py`, `static_audit/deep_provenance_audit.py` | `asn1crypto`, `pefile` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-04** | .NET Assembly, Electron ASAR, Qt `.rcc` & Companion APK Audits | Phases 0–3 | `dotnet_intel.py`, `dotnet_bundle.py`, `electron_unpack.py`, `qt_rcc_audit.py`, `qt_and_wide_extractor.py`, `companion_mobile_audit.py`, `mobile_companion/apk_deep_audit.py` | `dnfile`, stdlib `zipfile` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-05** | String, Secret, Local Token Storage, AI-Code & MCP/Agent Audits | Phases 0–3 | `string_intel.py`, `secrets_db_audit.py`, `local_storage_token_audit.py`, `browser_profile_audit.py`, `embedded_api_audit.py`, `ai_code_risk_audit.py`, `mcp_agent_audit.py` | Stdlib `re`, `sqlite3`, `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-06** | Offline SCA, Crypto/Anti-Tamper, Licensing & Dependency Confusion | Phase 1 | `sca_fingerprint.py`, `offline_vuln_db.py`, `crypto_antitamper_audit.py`, `licensing_and_residue_audit.py`, `supply_chain/dependency_confusion_audit.py`, `spdx_and_diff.py` | `config/offline_vulns.json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-07** | Decompilation, Managed Bytecode & Expanded SAST | Phases 1–3 | `decompile_semgrep_audit.py`, `managed_bytecode_audit.py`, `expanded_sast_audit.py`, `payload_unpacker.py` | Optional `ilspycmd`, `jadx`, `semgrep` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-08** | Host Offline Posture, ACL/SDDL, Firewall, Container & State Diff | Phases 1–3 | `host_offline/acl_installer.py`, `windows_posture_audit.py`, `trust_firewall_audit.py`, `state_diff_audit.py`, `container_audit.py`, `container_audit/docker_runtime_posture.py`, `host_posture/win_firewall_exposure.py` | `core/sddl.py`, `collector/collect_host.py` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-09** | Offline IPC Pipes, Custom URI Schemes & DLL Hijacking (Procmon) | Phase 3 | `host_offline/ipc_pipe_prober.py`, `host_offline/ipc_uri_audit.py`, `host_offline/dll_hijack_parser.py` | `pefile`, CSV parser | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-10** | PCAP Wire Dissectors (HTTP, TDS, PG, MQTT, HTTP/2) & TLS/DNS Posture | Phase 2 | `network_protocol/pcap_analyzer.py`, `wire_dissectors.py`, `tls_inspector.py`, `ja3_fingerprint.py`, `local_http_posture.py`, `network/local_http_prober.py`, `http_header_audit.py`, `dns_and_anomaly_audit.py` | `scapy`, `dpkt`, stdlib `ssl`/`socket` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-11** | Authorization-Gated Runtime Memory Canaries, Frida Hooks & DAST | Phase 4 | `runtime_gated/memory_retention.py`, `runtime_memory/frida_trace_audit.py`, `runtime/expanded_dast_analyzer.py` | `--authorized`, optional Frida harness | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **TC-12** | Unified Schema, Coverage Gate, PDF/HTML/JSON/SARIF/SBOM Reporting & Retest Diff | Phases 0–4 | `core/schema.py`, `coverage.py`, `surface_inventory.py`, `compliance_loader.py`, `pdf_exporter.py`, `sbom_exporter.py`, `assessment_diff.py`, `reporting/csv_exporter.py` | `PyYAML`, `weasyprint` (optional PDF) | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |

---

## Part B — TIRnet, TIRad, Intelligence, Enterprise & Product Security Modules (`M1`–`M50`)

| Feature ID | Feature Name | Origin Phase | Authoritative Module(s) | Key Dependencies | Integration Status | Unit Test | Integration Test | Security Test | Regression Test | Final Status |
|---|---|---|---|---|---|---|---|---|---|---|
| **M1** | Internal Network Discovery & Asset Criticality | v3.5–3.6 | `analyzer/modules/tirnet/discovery.py` | Stdlib `socket`, `ipaddress` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M2** | SMB Security (SMBv1, Signing, Encryption, Guest/Null, Shares) | v3.5–3.6 | `analyzer/modules/tirnet/smb_audit.py` | Stdlib `socket`, `struct` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M3** | LDAP / LDAPS Security (Signing, CBT, Anon, Simple Bind, Cert) | v3.5–3.6 | `analyzer/modules/tirad/ldap_audit.py` | Stdlib `socket`, `ssl` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M4** | Kerberos Exposure (SPN, AS-REP, Weak Etypes — Read-Only) | v3.5–3.6 | `analyzer/modules/tirad/kerberos_audit.py` | Stdlib `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M5** | Active Directory Posture (Policies, Priv Groups, Stale, Delegation, Trusts, GPO) | v3.5–3.6 | `analyzer/modules/tirad/ad_posture_audit.py` | Stdlib `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M6** | AD ACL & Privilege Engine (Confirmed vs Potential Paths + SVG) | v3.5–3.6 | `analyzer/modules/tirad/ad_acl_audit.py` | Stdlib `collections`, `html` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M7** | Passive NTLM Policy & Cross-Module Relay Correlation | v3.5–3.6 | `analyzer/modules/tirnet/ntlm_relay_audit.py` | TIRnet/TIRad finding feeds | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M8** | Internal TLS/SSL & X.509 Certificate Posture | v3.5–3.6 | `analyzer/modules/tirnet/tls_internal_audit.py` | Stdlib `ssl`, `asn1crypto` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M9** | Build/KB-Aware Patch/CVE & OS EOL Assessment | v3.5–3.6 | `analyzer/modules/tirnet/vuln_patch_audit.py` | `config/offline_vulns.json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M10** | Dual Executive/Technical HTML/PDF/JSON/CSV + Compliance Mapping | v3.5–3.6 | `analyzer/reporting/tirnet_tirad_report.py`, `tirnet/compliance_and_scoring.py` | `weasyprint` (optional PDF) | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M11** | Extended Services Live & Offline (RDP NLA, MSSQL, WinRM, DNS) | v3.6 | `analyzer/modules/tirnet/live_service_probes.py`, `service_posture.py` | Stdlib `socket`, `ssl` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M12** | Credential Vault (DPAPI), Profiles, Guardrails, Checkpoints, Triage & Retest | v3.6 | `analyzer/core/credential_vault.py`, `tirnet/governance_and_profiles.py` | Windows DPAPI (`ctypes`), `PyYAML` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M13** | ADCS Posture (ESC1–ESC8) & SYSVOL/GPO Deep Parser | v3.7 | `analyzer/modules/tirad/adcs_audit.py`, `gpo_sysvol_audit.py` | Stdlib `configparser`, `xml` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M14** | Offline Local Ollama Executive Triage & Narrative Synthesis | v3.8 | `analyzer/modules/tirnet/ollama_triage.py` | Loopback HTTP (`urllib`), optional Ollama | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M15** | SQLite Engagement Store, Migrations & Historical Trend Dashboard | v3.9 | `analyzer/core/tir_database.py` | Stdlib `sqlite3` (WAL v4) | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M16** | SIEM CEF v0, SARIF v2.1.0 & Threshold-Gated Webhook Connectors | v4.0 | `analyzer/integrations/siem_exporter.py` | Stdlib `urllib`, `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M17** | Loopback-Only Local Web Workbench & REST API | v4.0 | `analyzer/integrations/tir_web_ui.py` | Stdlib `http.server`, `tir_database.py` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M18** | Multi-Hop AD Tier-0 Attack-Path & Chokepoint Engine | v4.1 | `analyzer/modules/tirad/attack_path_engine.py` | Stdlib `collections`, `html` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M19** | Policy-as-Code Compliance & CI/CD Release Gate | v4.1 | `analyzer/core/policy_gate.py`, `config/tirnet_policy_gate.yaml` | `PyYAML` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M20** | Cryptographic Engagement Evidence Sealing & Verification | v4.1 | `analyzer/core/workspace_seal.py` | Stdlib `hashlib`, `hmac`, `sqlite3` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M21** | Finding Validation Engine (Independent Methods, Classification, Conflicts, Staleness, History) | v4.2 | `analyzer/core/finding_validator.py` | `tir_database.py`, `schema.py` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M22** | Evidence Intelligence Engine (SHA-256 Repo, Provenance, Mapping, Export ZIP) | v4.2 | `analyzer/core/evidence_intelligence.py` | Stdlib `hashlib`, `zipfile` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M23** | False Positive Management (Duplicates, Justification, Assessor Validation, Expiry, Auto-Reopen) | v4.2 | `analyzer/core/false_positive_manager.py` | `tir_database.py`, `schema.py` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M24** | Advanced Risk Scoring (7 Factors + Bounded Compensating Controls) | v4.2 | `analyzer/core/risk_scoring.py`, `config/tirnet_risk_model.yaml` | `PyYAML` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M25** | Remediation Verification (Before/After, Positive Closure Proof, Residual Risk, Lifecycle) | v4.2 | `analyzer/core/remediation_verifier.py` | `tir_database.py`, `risk_scoring.py` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M26** | Entra ID & Hybrid Identity Security | v4.3 | `analyzer/modules/tirad/entra_hybrid_audit.py` | Stdlib `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M27** | Advanced ADCS Assessment (ESC9–ESC16, CA Crypto & Audit Hygiene) | v4.3 | `analyzer/modules/tirad/adcs_advanced_audit.py` | Stdlib `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M28** | Identity Lifecycle Assessment (Leavers, Non-Expiring, AdminCount Orphans, gMSA/PAM) | v4.3 | `analyzer/modules/tirad/identity_lifecycle_audit.py` | Stdlib `datetime`, `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M29** | Windows Endpoint Security Baseline (LSASS PPL, Credential Guard, ASR, BitLocker, LAPS, WDAC) | v4.3 | `analyzer/modules/tirnet/windows_endpoint_baseline.py` | Stdlib `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M30** | Network Segmentation Assessment (Tier-0 Isolation, East-West Exposure, Firewall Rules) | v4.3 | `analyzer/modules/tirnet/network_segmentation_audit.py` | Stdlib `ipaddress`, `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M31** | Advanced DNS Security (DNSSEC, Dynamic Updates/ADIDNS, LLMNR/NBT-NS/mDNS, RRL & Logging) | v4.3 | `analyzer/modules/tirnet/dns_security_audit.py` | Stdlib `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M32** | Windows Remote Management Security (WinRM CBT/CredSSP, JEA/DCOM, RDP CredGuard, OpenSSH) | v4.3 | `analyzer/modules/tirnet/remote_mgmt_audit.py` | Stdlib `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M33** | Database & Middleware Security (MSSQL/PG/MySQL/Oracle, Redis/RabbitMQ/Kafka, IIS/Tomcat/Nginx/JMX) | v4.3 | `analyzer/modules/tirnet/db_middleware_audit.py` | Stdlib `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M34** | Multi-Client Engagement Management & Tenant Isolation | v4.4 | `analyzer/core/enterprise_manager.py` | `tir_database.py` (v4) | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M35** | Role-Based Access Control (Token Principals & Tenant Scope across API/Workflows) | v4.4 | `analyzer/core/enterprise_manager.py`, `governance_rbac.py`, `tir_web_ui.py` | Stdlib `hmac`, `hashlib` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M36** | Centralized Cross-Run Asset Inventory | v4.4 | `analyzer/core/enterprise_manager.py`, `tir_database.py` | SQLite `asset_inventory` table | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M37** | Assessment Workflow Management (State Machine & RBAC Approvals) | v4.4 | `analyzer/core/enterprise_workflow.py` | `enterprise_manager.py` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M38** | Scheduled Assessments (Recurring Registry & Windows Task Scheduler Preview) | v4.4 | `analyzer/core/enterprise_workflow.py`, `scripts/schedule_tirnet_assessment.ps1` | `tir_database.py`, `schtasks` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M39** | Distributed Assessment Support (Worker Registry, Sharding & Integrity Merge) | v4.4 | `analyzer/core/distributed_coordinator.py` | Stdlib `hashlib`, `tir_database.py` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M40** | Threat Intelligence Integration (Offline-First KEV/EPSS/IOC/ATT&CK Enrichment) | v4.4 | `analyzer/modules/online_intel/threat_intel_feed.py`, `intel_enricher.py`, `ip_reputation_enricher.py` | `config/threat_intel_sample.json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M41** | Expanded SIEM (CEF, SARIF, LEEF v2.0, OCSF) & Ticketing (Jira/ServiceNow/GitHub) | v4.4 | `analyzer/integrations/siem_exporter.py`, `ticketing_connector.py` | Stdlib `json`, `urllib` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M42** | Versioned REST APIs (`/api/v1/*`) with RBAC & Tenant Scoping | v4.4 | `analyzer/integrations/tir_web_ui.py` | `enterprise_manager.py`, `enterprise_workflow.py` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M43** | SQLite Database Backup & Integrity-Verified Restoration | v4.5 | `analyzer/core/tir_database.py` | Stdlib `sqlite3`, `hashlib`, `hmac` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M44** | Self-Security Assessment, Dependency SBOM, Signed Releases, Reproducible Build & Perf | v4.5 | `analyzer/core/product_security.py` | Stdlib `ast`, `hashlib`, `hmac`, `zipfile` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M45** | Windows Deployment, Backup & Recovery Automation | v4.5 | `scripts/deploy_and_recover.ps1` | PowerShell, `tirtcp` CLI | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M46** | AD Attack-Path Per-Edge Evidence & Path Confidence Scoring | v4.5 | `analyzer/modules/tirad/attack_path_engine.py` | `M6`/`M13`/`M18` feeds | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M47** | Policy-as-Code Fail-Closed Enforcement | v4.5 | `analyzer/core/policy_gate.py` | `PyYAML` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M48** | Workspace Seal Anti-Strip & Path-Traversal Verification | v4.5 | `analyzer/core/workspace_seal.py` | Stdlib `pathlib`, `hmac`, `sqlite3` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M49** | Ollama Prompt-Injection Detection & Neutralization | v4.5 | `analyzer/modules/tirnet/ollama_triage.py` | Stdlib `re`, `json` | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |
| **M50** | REST API Rate Limiting / Strict Auth & Offline Package Anti-Downgrade | v4.5 | `analyzer/integrations/tir_web_ui.py`, `api_and_webhooks.py`, `tirnet/governance_and_profiles.py` | `SlidingWindowRateLimiter`, HMAC | Integrated | Passed | Passed | Passed | Passed | **1. Implemented and verified** |

---

## Part C — Explicitly Scoped Non-Production / Planned Items

| Feature ID | Feature Name | Status Classification | Notes for Assessors & Release Gate |
|---|---|---|---|
| **TC-PLAN-01** | Interactive Windows MSI / NSIS GUI Setup Wizard | **4. Planned but not implemented** | `v1.0.0` distributes via portable `dist\TIRtcp_win64\` executable bundle, `scripts\deploy_and_recover.ps1`, and clean Python `.venv`. Interactive MSI installer is not included in `v1.0.0`. |
