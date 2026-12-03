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

## 3. Non-Invasive Design Boundaries
- Defaults strictly to --assessment-mode unauth (read-only).
- Does not perform credential extraction, password cracking, TGS ticket dumping, NTLM relay execution, or authentication coercion.
