# TIRnet / TIRad Feature Implementation & Acceptance Matrix

| ID | Capability Area | Priority | Status | Implementation Module(s) |
| :--- | :--- | :--- | :--- | :--- |
| M1 | Internal Network Discovery & Asset Criticality | P1 | Implemented & Tested | analyzer/modules/tirnet/discovery.py |
| M2 | SMB Security (SMBv1, Signing, Encryption, Guest/Null, Shares) | P1 | Implemented & Tested | analyzer/modules/tirnet/smb_audit.py |
| M3 | LDAP / LDAPS Security (Signing, CBT, Anon, Simple Bind, Cert) | P1 | Implemented & Tested | analyzer/modules/tirad/ldap_audit.py |
| M4 | Kerberos Exposure (SPN, AS-REP, Weak Etypes - Read-Only) | P1 | Implemented & Tested | analyzer/modules/tirad/kerberos_audit.py |
| M5 | Active Directory Posture (Policies, Priv Groups, Stale, Delegation, Trusts, GPO) | P1 | Implemented & Tested | analyzer/modules/tirad/ad_posture_audit.py |
| M6 | AD ACL & Privilege Engine (Confirmed vs. Potential Paths + SVG) | P1 | Implemented & Tested | analyzer/modules/tirad/ad_acl_audit.py |
| M7 | Passive NTLM Policy & Cross-Module Relay Correlation | P1 | Implemented & Tested | analyzer/modules/tirnet/ntlm_relay_audit.py |
| M8 | Internal TLS/SSL & X.509 Certificate Posture | P1 | Implemented & Tested | analyzer/modules/tirnet/tls_internal_audit.py |
| M9 | Build/KB-Aware Patch/CVE & OS EOL Assessment | P1 | Implemented & Tested | analyzer/modules/tirnet/vuln_patch_audit.py |
| M10 | Dual Executive/Technical HTML/PDF/JSON/CSV + Compliance Mapping | P1 | Implemented & Tested | analyzer/reporting/tirnet_tirad_report.py |
| M11 | Extended Services Live & Offline (RDP NLA, MSSQL, WinRM, DNS) | P2 | Implemented & Tested | analyzer/modules/tirnet/live_service_probes.py |
| M12 | Credential Vault (DPAPI), Profiles, Guardrails, Checkpoints, Triage & Retest | P2 | Implemented & Tested | analyzer/core/credential_vault.py, governance_and_profiles.py |
| M13 | ADCS Posture (ESC1-ESC8) & SYSVOL/GPO Deep Parser | P2 | Implemented & Tested | analyzer/modules/tirad/adcs_audit.py, gpo_sysvol_audit.py |
| M14 | Offline Local Ollama Executive Triage & Narrative Synthesis | P2 | Implemented & Tested | analyzer/modules/tirnet/ollama_triage.py |
| M15 | SQLite Engagement Store, Migrations & Historical Trend Dashboard | P1 | Implemented & Tested | analyzer/core/tir_database.py |
| M16 | SIEM CEF v0, SARIF v2.1.0 & Threshold-Gated Webhook Connectors | P2 | Implemented & Tested | analyzer/integrations/siem_exporter.py |
| M17 | Loopback-Only Local Web Workbench & REST API | P2 | Implemented & Tested | analyzer/integrations/tir_web_ui.py |
| M18 | Multi-Hop AD Tier-0 Attack-Path & Chokepoint Engine | P2 | Implemented & Tested | analyzer/modules/tirad/attack_path_engine.py |
| M19 | Policy-as-Code Compliance & CI/CD Release Gate | P2 | Implemented & Tested | analyzer/core/policy_gate.py, config/tirnet_policy_gate.yaml |
| M20 | Cryptographic Engagement Evidence Sealing & Verification | P2 | Implemented & Tested | analyzer/core/workspace_seal.py |
| M21 | Finding Validation Engine (Independent Methods, Classification, Conflicts, Staleness, History) | P1 | Implemented & Tested | analyzer/core/finding_validator.py |
| M22 | Evidence Intelligence Engine (Centralized SHA-256 Repo, Provenance, Mapping, Export) | P1 | Implemented & Tested | analyzer/core/evidence_intelligence.py |
| M23 | False Positive Management (Duplicates, Justification, Assessor Validation, Expiry, Auto-Reopen) | P1 | Implemented & Tested | analyzer/core/false_positive_manager.py |
| M24 | Advanced Risk Scoring (Asset Criticality, CVSS, Exploitability, Exposure, Confidence, Impact, Controls) | P1 | Implemented & Tested | analyzer/core/risk_scoring.py, config/tirnet_risk_model.yaml |
| M25 | Remediation Verification (Before/After, Closure Proof, Residual Risk, Lifecycle Tracking) | P1 | Implemented & Tested | analyzer/core/remediation_verifier.py |
| M26 | Entra ID & Hybrid Identity Security (Seamless SSO, AD Connect, Conditional Access, Apps) | P1 | Implemented & Tested | analyzer/modules/tirad/entra_hybrid_audit.py |
| M27 | Advanced ADCS Assessment (ESC9-ESC16, CA Crypto & Audit Hygiene) | P1 | Implemented & Tested | analyzer/modules/tirad/adcs_advanced_audit.py |
| M28 | Identity Lifecycle Assessment (Leavers, Non-Expiring Passwords, AdminCount Orphans, gMSA/PAM) | P1 | Implemented & Tested | analyzer/modules/tirad/identity_lifecycle_audit.py |
| M29 | Windows Endpoint Security Baseline (LSASS PPL, Credential Guard, ASR, BitLocker, LAPS, WDAC) | P1 | Implemented & Tested | analyzer/modules/tirnet/windows_endpoint_baseline.py |
| M30 | Network Segmentation Assessment (Tier-0 Isolation, East-West Exposure, Firewall Rules) | P1 | Implemented & Tested | analyzer/modules/tirnet/network_segmentation_audit.py |
| M31 | Advanced DNS Security (DNSSEC, Dynamic Updates/ADIDNS, LLMNR/NBT-NS/mDNS, RRL & Logging) | P2 | Implemented & Tested | analyzer/modules/tirnet/dns_security_audit.py |
| M32 | Windows Remote Management Security (WinRM CBT/CredSSP, JEA/DCOM, RDP CredGuard, OpenSSH) | P2 | Implemented & Tested | analyzer/modules/tirnet/remote_mgmt_audit.py |
| M33 | Database & Middleware Security (MSSQL/PG/MySQL/Redis/Kafka/Tomcat/IIS Hardening) | P2 | Implemented & Tested | analyzer/modules/tirnet/db_middleware_audit.py |
| M34 | Multi-Client Engagement Management & Tenant Isolation | P1 | Implemented & Tested | analyzer/core/enterprise_manager.py |
| M35 | Role-Based Access Control (Token Principals & Tenant Scope across API/Workflows) | P1 | Implemented & Tested | analyzer/core/enterprise_manager.py, tir_web_ui.py |
| M36 | Centralized Cross-Run Asset Inventory | P1 | Implemented & Tested | analyzer/core/enterprise_manager.py, tir_database.py |
| M37 | Assessment Workflow Management (State Machine & RBAC Approvals) | P2 | Implemented & Tested | analyzer/core/enterprise_workflow.py |
| M38 | Scheduled Assessments (Recurring Registry & Windows Task Scheduler Preview) | P2 | Implemented & Tested | analyzer/core/enterprise_workflow.py |
| M39 | Distributed Assessment Support (Worker Registry, Sharding & Integrity Merge) | P2 | Implemented & Tested | analyzer/core/distributed_coordinator.py |
| M40 | Threat Intelligence Integration (Offline-First KEV/EPSS/IOC/ATT&CK Enrichment) | P1 | Implemented & Tested | analyzer/modules/online_intel/threat_intel_feed.py |
| M41 | Expanded SIEM (CEF, SARIF, LEEF v2.0, OCSF) & Ticketing (Jira/ServiceNow/GitHub) | P2 | Implemented & Tested | analyzer/integrations/siem_exporter.py, ticketing_connector.py |
| M42 | Versioned REST APIs (/api/v1/*) with RBAC & Tenant Scoping | P1 | Implemented & Tested | analyzer/integrations/tir_web_ui.py |
| M43 | SQLite Database Backup & Integrity-Verified Restoration | P1 | Implemented & Tested | analyzer/core/tir_database.py |
| M44 | Self-Security Assessment, Dependency SBOM, Signed Releases, Reproducible Build & Perf | P1 | Implemented & Tested | analyzer/core/product_security.py |
| M45 | Windows Deployment, Backup & Recovery Automation | P2 | Implemented & Tested | scripts/deploy_and_recover.ps1 |
| M46 | AD Attack-Path Per-Edge Evidence & Path Confidence Scoring | P1 | Implemented & Tested | analyzer/modules/tirad/attack_path_engine.py |
| M47 | Policy-as-Code Fail-Closed Enforcement | P1 | Implemented & Tested | analyzer/core/policy_gate.py |
| M48 | Workspace Seal Anti-Strip & Path-Traversal Verification | P1 | Implemented & Tested | analyzer/core/workspace_seal.py |
| M49 | Ollama Prompt-Injection Detection & Neutralization | P1 | Implemented & Tested | analyzer/modules/tirnet/ollama_triage.py |
| M50 | REST API Rate Limiting / Strict Auth & Offline Package Anti-Downgrade | P1 | Implemented & Tested | analyzer/integrations/tir_web_ui.py, governance_and_profiles.py |
