# TIRtcp v1.0.0 — System & Engagement Administrator Guide

**Target Audience:** Assessment Team Leads, System Administrators, Security Architects  

---

## 1. Security Responsibilities & Architectural Controls Overview

Administrators deploying TIRtcp across assessment teams manage four critical governance subsystems:
1. **Role-Based Access Control (`M35`) & Multi-Client Tenant Isolation (`M34`)**
2. **SQLite Engagement Database Administration, WAL Concurrency & Backup/Recovery (`M15`, `M43`, `M45`)**
3. **Cryptographic Keys, DPAPI Credential Vault, Sealing & Offline Update Signing (`M12`, `M20`, `M48`, `M50`)**
4. **Configuration Baselines, Policy-as-Code Thresholds & Scheduled Automation (`M19`, `M38`, `M47`)**

---

## 2. User Roles & Permissions Matrix (`analyzer/core/enterprise_manager.py` & `governance_rbac.py`)

| Role | Scope & Permitted Operations | Prohibited Operations |
|---|---|---|
| **`admin`** | Onboarding new `--client-id` tenants, managing RBAC token principals, full `/api/v1/*` GET/POST routes, workflow overrides, database backup/restore operations. | Cannot forge historical `SEAL_MANIFEST.json` signatures without the secret HMAC key. |
| **`assessor`** | Execute assessments (`--target`, TIRnet/TIRad), upload distributed worker bundles (`--worker-result`), record findings & evidence ZIPs, submit workflows for `EVIDENCE_REVIEW`. | Cannot approve own false-positive suppressions or alter system RBAC roles. |
| **`reviewer`** | Review evidence intelligence (`M22`), validate/classify findings (`M21`), approve/reject `--strict-suppression` requests (`M23`), advance workflows (`EVIDENCE_REVIEW -> APPROVED`). | Cannot modify tenant configurations or delete audit logs. |
| **`auditor`** | Strict read-only access to `/api/v1/runs`, `/api/v1/assets`, `/api/v1/clients`, SIEM exports (`CEF`, `SARIF`, `LEEF`, `OCSF`), and seal verification. | Zero write or scan-trigger permissions. |

### Launching the Loopback RBAC API Securely
```powershell
$env:TIRTCP_UI_TOKEN = "StrongRandomAdminToken_ChangeInProd_2026"
.\dist\TIRtcp_win64\tirtcp.exe `
  --target .\scope.txt `
  --tirnet-snapshot-json .\net.json `
  --history-db .\data\tir_history.db `
  --client-id CORP-PROD `
  --serve-ui --ui-port 8765 --ui-token "$env:TIRTCP_UI_TOKEN" `
  --output .\reports\admin_console
```
*(API strictly enforces loopback binding `127.0.0.1`, sliding-window rate limiting `240 req/min`, CSP headers, and fail-closed Bearer verification.)*

---

## 3. Database Administration, Backup & Disaster Recovery (`M15`, `M43`, `M45`)

- **Engine:** Embedded SQLite `v4` schema (`20` tables including `engagements`, `clients`, `asset_inventory`, `findings`, `finding_validation_history`, `evidence_repository`, `finding_suppressions`, `remediation_tracking`, `assessment_workflows`, `scheduled_assessments`, `distributed_tasks`, `audit_events`).
- **Concurrency:** `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA busy_timeout=5000` are enabled automatically in `analyzer/core/tir_database.py`.

### Routine Scheduled Backup Procedure
```powershell
$env:TIRTCP_SEAL_KEY = "<HMAC-SECRET-HEX>"
.\dist\TIRtcp_win64\tirtcp.exe --backup-db .\data\tir_history.db --backup-dir .\backups --seal-key "$env:TIRTCP_SEAL_KEY"
```
Each backup writes both `<name>_backup_<timestamp>.db` and `<name>_backup_<timestamp>.manifest.json` containing SHA-256 + HMAC integrity metadata and SQLite `PRAGMA integrity_check` verification.

### Verified Recovery Restore Procedure
```powershell
.\dist\TIRtcp_win64\tirtcp.exe `
  --restore-db .\backups\<backup_file>.db `
  --history-db .\data\tir_history.db `
  --seal-key "$env:TIRTCP_SEAL_KEY"
```
TIRtcp automatically snapshots any pre-existing target `.db` before overwriting and aborts restore immediately if SHA-256/HMAC fails!

---

## 4. Configuration Customization & Offline Signature Updates (`M50`)

- **Risk Weights (`config\tirnet_risk_model.yaml`):** Tune the 7-factor M24 scoring curve or adjust maximum compensating control mitigation bounds.
- **Compliance Gates (`config\tirnet_policy_gate.yaml`):** Define organization-specific `max_critical`, `max_high`, or score floors under `baseline_audit`, `strict_production`, or `bfsi_regulated`.
- **Signed Offline Intelligence Packages (`M50`):** Build signed update archives in connected staging via `scripts\package_offline_update.py` using HMAC signatures; target offline stations enforce mandatory HMAC + strict semantic version anti-downgrade before applying `offline_vulns.json` updates.
- **Automated Windows Task Scheduler (`M38`):** Register recurring unattended assessments cleanly via `.\scripts\schedule_tirnet_assessment.ps1`.

---

## 5. Pre-Deployment Security & Self-Check Routine (`M44`)

Before pushing updates or onboarding a new assessment laptop, run:
```powershell
.\dist\TIRtcp_win64\tirtcp.exe --self-security-check
.\dist\TIRtcp_win64\tirtcp.exe --platform-sbom .\docs\THIRD_PARTY_SBOM.cdx.json
powershell -ExecutionPolicy Bypass -File .\scripts\verify_release_acceptance.ps1
```
