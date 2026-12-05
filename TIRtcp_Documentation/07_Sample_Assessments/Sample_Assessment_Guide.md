# TIRtcp v1.0.0 — End-to-End Sample Assessment Guide

This guide walks analysts step-by-step through three complete real assessments pre-executed against `dist\TIRtcp_win64\tirtcp.exe`. Every input file, console log, JSON artifact, and HTML/PDF report shown below is included inside `07_Sample_Assessments\`.

---

## Sample Scenario 1 — Offline Thick-Client PE, PCAP & Procmon Assessment (`ENG-SAMPLE-TC01`)

### Inputs Used (`Sample_Inputs\`)
- `unsigned_client_stub.exe` — Unsigned Windows PE sample binary
- `cleartext_http.pcap` — Captured network traffic containing unencrypted HTTP credential exchange
- `sample_procmon.csv` — Process Monitor trace for DLL search-order & Named Pipe correlation

### Executed Command (`Sample_Outputs\_terminal_logs\03_thick_client_run.txt`)
```powershell
.\dist\TIRtcp_win64\tirtcp.exe `
  --target .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\unsigned_client_stub.exe `
  --pcap .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\cleartext_http.pcap `
  --procmon-csv .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_procmon.csv `
  --compliance bfsi `
  --engagement-id ENG-SAMPLE-TC01 `
  --no-active-probe `
  --sbom --pdf `
  --output .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Outputs\thick_client_run
```

### Observed Results
- **Console Status:** `Fail=2 | Verified Pass=4 | Tooling Gap=4 | Observations=2` (`High=1`, `Medium=1`)
- **Overall Risk Score:** `17/100 (Low Risk)`
- **Generated Deliverables (`Sample_Reports\`):**
  - `thick_client_tirtcp_unsigned_client_stub.html` & `.pdf`
  - `thick_client_tirtcp_unsigned_client_stub.json` & `.sarif`
  - `thick_client_tirtcp_unsigned_client_stub_sbom.cdx.json`
- **Visual Figures:** `09_Screenshots\Fig_02_ThickClient_Audit_Execution.png`, `Fig_03_ThickClient_HTML_Report.png`.

---

## Sample Scenario 2 — Full Air-Gapped TIRnet + TIRad + M21–M50 Enterprise Assessment (`ENG-SAMPLE-INFRA01`)

### Inputs Used (`Sample_Inputs\`)
- `scope_targets.txt` (`10.20.0.10`, `10.20.0.25`, `corp.example.local`)
- `sample_net_snapshot.json` (Endpoint baselines, DNSSEC/LLMNR, WinRM/RDP, MSSQL/Redis snapshots)
- `sample_ad_snapshot.json` (ADCS templates/CA, Leaver/AdminCount users, WriteDacl -> Domain Admins ACL chain)
- `sample_entra_snapshot.json` (Seamless SSO key age + Conditional Access legacy auth policy)
- `sample_segmentation_snapshot.json` (Workstation -> Tier-0 SMB/RDP exposure)
- `..\..\config\threat_intel_sample.json` (Offline Threat Intel KEV/EPSS enrichment)

### Executed Command (`Sample_Outputs\_terminal_logs\04_infra_run_1.txt`)
```powershell
.\dist\TIRtcp_win64\tirtcp.exe `
  --target .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\scope_targets.txt `
  --tirnet-profile airgapped_offline `
  --tirnet-snapshot-json .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_net_snapshot.json `
  --tirad-offline-bundle .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_ad_snapshot.json `
  --entra-snapshot-json .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_entra_snapshot.json `
  --segmentation-json .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_segmentation_snapshot.json `
  --threat-intel-json .\config\threat_intel_sample.json `
  --history-db .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Outputs\sample_tir_history.db `
  --client-id CLIENT-ACME `
  --seal-evidence --export-evidence-zip --ticket-export jira `
  --engagement-id ENG-SAMPLE-INFRA01 `
  --output .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Outputs\infra_run
```

### Observed Results & Artifacts
- **Console Status:** `Fail=22 | Verified Pass=6` (`Critical=4`, `High=13`, `Medium=4`, `Low=1`)
- **Key Findings Identified:** `TIRAD-ADCS-001` (Critical ESC1), `TIRAD-ADCS-007` (ESC11), `TIRAD-ENTRA-003` (Legacy Auth Allowed), `TIRAD-LIFE-001` (Active Terminated Account `j.leaver`), `TIRNET-WIN-001` (No LSASS PPL/CredGuard), `TIRNET-SEG-001` (Tier-0 Boundary Gap), `TIRNET-DB-002` (Unauthenticated Redis `6379`), plus Multi-Hop Tier-0 Attack Paths.
- **Executive & Technical Reports (`Sample_Reports\`):**
  - `infra_tirnet_tirad_executive.html` & `.pdf` (`Fig_05_Executive_Security_Report.png`)
  - `infra_tirnet_tirad_technical.html` & `.pdf` (`Fig_06_Technical_Findings_and_AttackPath_SVG.png`)
  - `infra_tirnet_trend_dashboard.html` (generated after 2nd run `ENG-SAMPLE-INFRA02`, see `Fig_09_Trend_Dashboard_and_MultiRun_Delta.png`)
  - `infra_validation_summary.json`, `infra_advanced_risk_summary.json`, `infra_attack_paths.json`, `infra_tickets_jira.json`, `infra_tirnet_tirad_findings.ocsf.json`, `infra_SEAL_MANIFEST.json`.

---

## Sample Scenario 3 — Cryptographic Seal Check & SQLite Database Backup / Restore Verification

1. **Seal Verification (`Sample_Outputs\_terminal_logs\05_verify_seal_verified.txt`):**
   - Command: `.\dist\TIRtcp_win64\tirtcp.exe --verify-seal .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Outputs\infra_run\tirnet_tirad`
   - Output: `"verified": true, "manifest_hash_ok": true, "checked_files": 51` (`ExitCode: 0`).
2. **SQLite Backup & Restore (`06_backup_db.txt` & `07_restore_db.txt`):**
   - Command: `--backup-db` -> created `sample_tir_history_backup_*.db` (`495,616` bytes, `"integrity_check": "ok"`).
   - Command: `--restore-db` -> `"restored": true` with matching SHA-256 verification (`Fig_10_Database_Backup_Restore_and_Seal.png`).
