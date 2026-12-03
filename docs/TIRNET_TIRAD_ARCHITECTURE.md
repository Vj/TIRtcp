# TIRnet / TIRad Technical Architecture

## 1. Platform Integration
TIRnet (Internal Network Infrastructure Assessment) and TIRad (Active Directory & Windows Infrastructure Assessment) run natively inside TIRtcp (analyzer/tirtcp.py), sharing the common Finding schema, compliance enrichment, evidence handling, and multi-format reporting pipeline.

## 2. Module Map
- analyzer/core/credential_vault.py: Windows DPAPI credential storage, audit logging, and automatic secret redaction.
- analyzer/modules/tirnet/: discovery.py, smb_audit.py, tls_internal_audit.py, ntlm_relay_audit.py, live_service_probes.py, service_posture.py, vuln_patch_audit.py, governance_and_profiles.py, compliance_and_scoring.py, controller.py, integrated_runner.py.
- analyzer/modules/tirad/: ldap_audit.py, kerberos_audit.py, ad_posture_audit.py, ad_acl_audit.py, controller.py.
- analyzer/reporting/tirnet_tirad_report.py: Dual Management Executive + Detailed Technical HTML/PDF, JSON, CSV, and XSS-safe offline Attack-Path SVG renderer.

## 3. Non-Invasive Design Boundaries
- Defaults strictly to --assessment-mode unauth (read-only).
- Does not perform credential extraction, password cracking, TGS ticket dumping, NTLM relay execution, or authentication coercion.
