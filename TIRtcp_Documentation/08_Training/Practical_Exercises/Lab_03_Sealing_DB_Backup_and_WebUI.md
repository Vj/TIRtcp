# Practical Lab 03 — Cryptographic Sealing, SQLite Backup/Restore & RBAC Web Workbench

| Field | Lab Specification |
|---|---|
| **Objective** | Persist multiple runs into a SQLite WAL database under tenant scoping (`M34`), verify cryptographic workspace seals (`M20`/`M48`), back up and restore the database (`M43`), and launch the loopback Web Workbench REST API (`/api/v1/*`) with Bearer authentication (`M17`/`M42`). |
| **Input Files** | Output folder from Lab 02 (`.\reports\lab02\tirnet_tirad`), SQLite database (`.\data\lab03_history.db`) |
| **Preparation** | Define a strong session token `$env:TIRTCP_UI_TOKEN = "AnalystLabToken!2026"` in PowerShell. |
| **Execution Step 1 (DB Persistence)** | `.\dist\TIRtcp_win64\tirtcp.exe --target .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\scope_targets.txt --tirnet-profile airgapped_offline --tirnet-snapshot-json .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_net_snapshot.json --history-db .\data\lab03_history.db --client-id CLIENT-LAB --engagement-id ENG-LAB-03 --seal-evidence --output .\reports\lab03` |
| **Execution Step 2 (Seal Check)** | `.\dist\TIRtcp_win64\tirtcp.exe --verify-seal .\reports\lab03\tirnet_tirad` |
| **Execution Step 3 (Backup & Restore)** | `.\dist\TIRtcp_win64\tirtcp.exe --backup-db .\data\lab03_history.db --backup-dir .\backups` then `.\dist\TIRtcp_win64\tirtcp.exe --restore-db .\backups\<generated>.db --history-db .\data\lab03_restored.db` |
| **Execution Step 4 (Web Workbench)** | `.\dist\TIRtcp_win64\tirtcp.exe --target .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\scope_targets.txt --tirnet-snapshot-json .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_net_snapshot.json --history-db .\data\lab03_history.db --serve-ui --ui-port 8765 --ui-token "$env:TIRTCP_UI_TOKEN" --output .\reports\lab03_ui` |
| **Expected Output** | `--verify-seal` returns `"verified": true, "manifest_hash_ok": true`; `--backup-db` outputs SHA-256 manifest; `--serve-ui` binds strictly to `http://127.0.0.1:8765`. |
| **Interpretation & Recovery Test** | Test an unauthorized call (`curl http://127.0.0.1:8765/api/v1/runs`) to confirm HTTP `401 Unauthorized`, then pass `-Headers @{Authorization="Bearer $env:TIRTCP_UI_TOKEN"}` in PowerShell `Invoke-RestMethod` to retrieve runs JSON. |
