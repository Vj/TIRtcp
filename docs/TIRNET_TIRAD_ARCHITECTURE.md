# TIRnet / TIRad Technical Architecture

## 1. Platform Integration
TIRnet (Internal Network Infrastructure Assessment) and TIRad (Active Directory & Windows Infrastructure Assessment) run natively inside TIRtcp (analyzer/tirtcp.py), sharing the common Finding schema, compliance enrichment, evidence handling, and multi-format reporting pipeline.

## 2. Module Map
- analyzer/core/credential_vault.py: Windows DPAPI credential storage, audit logging, and automatic secret redaction.
- analyzer/modules/tirnet/: discovery.py, smb_audit.py, tls_internal_audit.py, ntlm_relay_audit.py, live_service_probes.py, service_posture.py, vuln_patch_audit.py, governance_and_profiles.py, compliance_and_scoring.py, controller.py, integrated_runner.py.
- analyzer/modules/tirad/: ldap_audit.py, kerberos_audit.py, ad_posture_audit.py, ad_acl_audit.py, controller.py.
- analyzer/reporting/tirnet_tirad_report.py: Dual Management Executive + Detailed Technical HTML/PDF, JSON, CSV, and XSS-safe offline Attack-Path SVG renderer.
- analyzer/core/finding_validator.py (M21): Multi-method validation, confirmed/probable/potential classification, conflict & staleness detection, and validation history.
- analyzer/core/evidence_intelligence.py (M22): Content-addressed SHA-256 evidence repository, provenance tracking, finding-to-evidence mapping, and JSON/ZIP export.
- analyzer/core/false_positive_manager.py (M23): Exact/semantic duplicate detection, assessor-validated suppressions with expiry, and automatic finding reopening.
- analyzer/core/risk_scoring.py (M24): 7-factor contextual risk scoring (asset criticality, CVSS, exploitability, exposure, confidence, business impact, compensating controls).
- analyzer/core/remediation_verifier.py (M25): Before/after reassessment diffing, positive closure verification, residual risk calculation, and SQLite v3 tracking.
- analyzer/modules/tirad/ (v4.3.0 M26–M28): entra_hybrid_audit.py, adcs_advanced_audit.py (ESC9–ESC16), identity_lifecycle_audit.py.
- analyzer/modules/tirnet/ (v4.3.0 M29–M33): windows_endpoint_baseline.py, network_segmentation_audit.py, dns_security_audit.py, remote_mgmt_audit.py, db_middleware_audit.py.
- analyzer/core/ (v4.4.0 M34–M39): enterprise_manager.py, enterprise_workflow.py, distributed_coordinator.py, tir_database.py (v4 schema).
- analyzer/integrations/ & online_intel/ (v4.4.0 M40–M42): threat_intel_feed.py, ticketing_connector.py, siem_exporter.py (CEF/SARIF/LEEF/OCSF), tir_web_ui.py (/api/v1/* RBAC REST API).
- analyzer/core/product_security.py & hardened subsystems (v4.5.0 M43–M50): Self-security AST/secret/ReDoS checks, CycloneDX platform SBOM, signed release manifests, reproducible archive hashing, DB backup/restore, attack-path confidence, fail-closed policy gate, Ollama prompt-injection filtering, and API rate limiting.

## 3. Non-Invasive Design Boundaries
- Defaults strictly to --assessment-mode unauth (read-only).
- Does not perform credential extraction, password cracking, TGS ticket dumping, NTLM relay execution, or authentication coercion.
