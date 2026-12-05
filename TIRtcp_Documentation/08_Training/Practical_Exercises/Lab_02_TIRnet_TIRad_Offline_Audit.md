# Practical Lab 02 — Air-Gapped TIRnet, TIRad, Threat Intel & Attack-Path Audit

| Field | Lab Specification |
|---|---|
| **Objective** | Analyze offline collected Windows host baselines, Active Directory snapshots, Entra ID hybrid configurations, network segmentation rules, and offline Threat Intel (`KEV`/`EPSS`), then review multi-hop AD Tier-0 Attack Paths and Jira tickets. |
| **Input Files** | `scope_targets.txt`, `sample_net_snapshot.json`, `sample_ad_snapshot.json`, `sample_entra_snapshot.json`, `sample_segmentation_snapshot.json`, `config\threat_intel_sample.json` |
| **Preparation** | Confirm `$env:PYTHONIOENCODING = "utf-8"` is set and verify read-only offline inputs do not contact any live production subnet. |
| **Execution (PowerShell)** | `.\dist\TIRtcp_win64\tirtcp.exe --target .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\scope_targets.txt --tirnet-profile airgapped_offline --tirnet-snapshot-json .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_net_snapshot.json --tirad-offline-bundle .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_ad_snapshot.json --entra-snapshot-json .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_entra_snapshot.json --segmentation-json .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_segmentation_snapshot.json --threat-intel-json .\config\threat_intel_sample.json --seal-evidence --export-evidence-zip --ticket-export jira --engagement-id ENG-LAB-02 --output .\reports\lab02` |
| **Expected Output** | Exit code `0`, Console summary showing `Fail=22 | Verified Pass=6` (`Critical=4`, `High=13`, `Medium=4`, `Low=1`), and folder `.\reports\lab02\tirnet_tirad\`. |
| **Interpretation** | Inspect AD attack paths (`Helpdesk_Admins` WriteDacl -> `Domain Admins`), Entra ID conditional access legacy auth exposure (`TIRAD-ENTRA-003`), workstation->Tier-0 SMB/RDP boundary gaps (`TIRNET-SEG-001`), and unauthenticated Redis/MSSQL findings (`TIRNET-DB-002`). |
| **Evidence Location** | SHA-256 evidence bundle is stored in `.\reports\lab02\tirnet_tirad\evidence_intelligence_bundle.zip` and `validation_summary.json`. Cryptographic manifest is in `SEAL_MANIFEST.json`. |
| **Report Deliverable** | Management summary: `tirnet_tirad_executive.pdf`. Full technical findings & Attack-Path SVG: `tirnet_tirad_technical.html`. Ticketing export: `tickets_jira.json`. |

## Analyst Verification Exercise
1. Open `.\reports\lab02\tirnet_tirad\tirnet_tirad_technical.html` and scroll to the **Tier-0 Attack-Path Graph (SVG)**.
2. Verify `Domain Users -> Helpdesk_Admins -> Domain Admins` displays edge confidence metrics (`M46`).
3. Re-run adding `--policy-gate strict_production` and confirm exit code `2` enforces fail-closed compliance gating (`M19`/`M47`).
