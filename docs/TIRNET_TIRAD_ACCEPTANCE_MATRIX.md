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
