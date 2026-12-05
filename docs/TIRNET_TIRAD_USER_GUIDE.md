# TIRnet / TIRad Installation & Operator User Guide

## 1. Prerequisites
- Windows 10/11 or Windows Server with Python 3.14 virtual environment (.venv).
- Existing TIRtcp dependencies installed. No external binary tools are required for core protocol probes.

## 2. Mode 1 — Unauthenticated Internal Network Sweep (Read-Only)

    python -m analyzer.tirtcp --target evidence\scope.txt --tirnet-profile unauth_quick --tirnet-subnet 192.168.10.0/24 --tirnet-allowlist 192.168.10.0/24 --tirad-dc 192.168.10.10 --tirnet-resume --engagement-id ENG-NET-001 --output reports\eng_net_001

## 3. Mode 2 — Air-Gapped / Offline Active Directory & Host Assessment
Step 1: Collect read-only host and directory snapshots inside the controlled domain:

    .\scripts\collect_ad_offline.ps1 -OutDir .\evidence\ad_offline

Step 2: Analyze offline on the assessment workstation:

    python -m analyzer.tirtcp --target evidence\scope.txt --tirnet-profile airgapped_offline --tirnet-snapshot-json evidence\ad_offline\tirnet_host_snapshot.json --tirad-offline-bundle evidence\ad_offline\ad_snapshot.json --engagement-id ENG-AD-001 --output reports\eng_ad_001

## 4. Outputs Generated (<output>/tirnet_tirad/)
- tirnet_tirad_executive.html & .pdf (Management Executive Report + 0-100 security score)
- tirnet_tirad_technical.html & .pdf (16-field Technical Report + offline AD Attack-Path SVG)
- tirnet_tirad_report.json & tirnet_tirad_findings.csv
- validation_summary.json (M21), evidence_intelligence_bundle.json/.zip (M22), false_positive_governance.json (M23), advanced_risk_summary.json (M24), remediation_verification.json (M25)

## 5. v4.2.0 CLI Options (M21–M25)
- `--evidence-max-age-days <N>`: Flag evidence older than `<N>` days as stale (default: `30`).
- `--evidence-repo <DIR>`: Store SHA-256 content-addressed evidence in a centralized directory.
- `--export-evidence-zip`: Export `evidence_intelligence_bundle.zip` alongside JSON manifest.
- `--risk-config <YAML>`: Custom M24 risk scoring model YAML (default: `config/tirnet_risk_model.yaml`).
- `--compensating-controls <CTRL>`: Repeatable environment compensating control (e.g. `mfa_enforced`, `network_segmentation`).
- `--strict-suppression`: Require explicit assessor identity and justification on all M23 suppression entries.
- `--verify-seal <DIR>`: Standalone verification of `SEAL_MANIFEST.json` (`--seal-key` optional).

## 6. v4.3.0 CLI Options (M26–M33 Advanced Assessment Modules)
- `--entra-snapshot-json <FILE>`: Offline Entra ID / Hybrid Identity snapshot JSON (M26).
- `--segmentation-json <FILE>`: Offline Network Segmentation zone matrix & firewall ACL snapshot JSON (M30).
- Advanced ADCS (M27) and Identity Lifecycle (M28) evaluate automatically from `--tirad-offline-bundle` / live AD data; Windows Endpoint Baseline (M29), Advanced DNS (M31), Remote Management (M32), and Database/Middleware (M33) evaluate automatically from `--tirnet-snapshot-json`.

## 7. v4.4.0 CLI Options (M34–M42 Enterprise Capabilities)
- `--client-id <ID>`: Tenant/client identifier for multi-client isolation & centralized asset inventory (M34/M36).
- `--threat-intel-json <FILE>`: Offline Threat Intelligence JSON feed for KEV/EPSS/IOC enrichment (M40).
- `--worker-result <FILE>`: Repeatable distributed worker finding bundle JSON to verify and aggregate (M39).
- `--ticket-export <jira|servicenow|github>`: Export qualifying Fail findings as Jira/ServiceNow/GitHub ticket JSON (M41).
- Versioned `/api/v1/` REST API (`--serve-ui`) exposes `/api/v1/clients`, `/api/v1/assets`, `/api/v1/runs`, `/api/v1/workflows`, `/api/v1/schedules`, `/api/v1/distributed/tasks`, and `/api/v1/runs/<id>/export/<cef|sarif|leef|ocsf>`.

## 8. v4.5.0 Product Security, Backup & Recovery CLI Options (M43–M50)
- `--backup-db <DB_PATH>` & `--backup-dir <DIR>`: Create an online integrity-verified SQLite backup (`--seal-key` adds HMAC signature).
- `--restore-db <BACKUP_FILE>` & `--history-db <TARGET_DB>`: Verify SHA-256/HMAC + SQLite integrity before restoring.
- `--self-security-check`: Run TIRtcp AST/secret/ReDoS self-security assessment.
- `--platform-sbom <OUT_JSON>`: Export CycloneDX 1.5 dependency SBOM with offline vulnerability check.
- `scripts/deploy_and_recover.ps1 -Action VerifyInstall|Backup|Recover|SelfCheck`: Windows deployment & recovery helper.
