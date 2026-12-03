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
