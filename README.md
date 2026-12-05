# TIRtcp — Consolidated Cybersecurity Assessment Platform (`v1.0.0`)

**TIRtcp (`1.0.0`, internal engine lineage `4.5.0`)** is an offline-first, consolidated Windows cybersecurity assessment, Active Directory / internal network auditing (`TIRnet` & `TIRad`), compliance verification, and enterprise governance platform.

---

## Core Capabilities

### 1. Thick-Client Security & Compliance Pipeline (Phases 0–4)
- **Phase 0 & 1 (Static Intelligence & Hardening):** PE/ASLR/DEP/CFG/CET/SafeSEH header hardening (`pefile`), offline PKCS#7 Authenticode & certificate provenance (`asn1crypto`), `.NET` assembly P/Invoke (`dnfile`), Electron `app.asar` & Qt `.rcc` inspection, companion APK audits, secret/credential redaction, offline OSV/KEV/EPSS SCA (`config/offline_vulns.json`), dependency confusion checks, and Windows `icacls`/SDDL host ACL & firewall posture.
- **Phase 2 (Network & Wire Dissectors):** Offline `PCAP`/`PCAPNG` dissection for HTTP, MSSQL TDS, PostgreSQL, MQTT, HTTP/2/gRPC, TLS SNI/JA3 fingerprinting (`scapy`/`dpkt`), DNS anomalies, and allowlisted local HTTP/TLS probing.
- **Phase 3 (Decompilation, Procmon & IPC):** Procmon CSV DLL search-order hijacking detection, optional headless `.NET`/`Java` decompilation & Semgrep SAST, offline Named Pipe ACLs, custom URI scheme checks, and host state-diffing (`--state-diff`).
- **Phase 4 (Authorization-Gated Runtime & Memory):** Post-logout diagnostic memory canary scanning (`--memory-dump`) and Frida runtime API trace auditing (`--runtime-hooks`), strictly gated behind `--authorized`.

### 2. TIRnet & TIRad Infrastructure, Identity & Enterprise Suite (`M1–M50`)
- **TIRnet Internal Network Audits:** Read-only network discovery (`M1`), SMB (`M2`), passive NTLM relay correlation (`M7`), internal TLS/X.509 (`M8`), build/KB patch & EOL (`M9`), extended service probes (`M11`), Windows Endpoint Baseline (`M29`), Network Segmentation (`M30`), Advanced DNS Security (`M31`), Remote Management (`M32`), and Database & Middleware (`M33`).
- **TIRad Identity & Active Directory Audits:** LDAP/LDAPS (`M3`), read-only Kerberos SPN/AS-REP (`M4`), AD posture (`M5`), AD ACL Tier-0 privilege engine (`M6`), ADCS ESC1–ESC16 (`M13`, `M27`), SYSVOL/GPO deep parsing (`M13`), Multi-Hop Tier-0 Attack-Path chokepoints & confidence scoring (`M18`, `M46`), Entra ID & Hybrid Identity (`M26`), and Identity Lifecycle (`M28`).
- **Validation, Evidence, Governance & Enterprise Ops:** Finding Validation (`M21`), SHA-256 Content-Addressed Evidence Intelligence & ZIP export (`M22`), False Positive expiry & auto-reopen (`M23`), 7-Factor Risk Scoring (`M24`), Remediation Verification (`M25`), Multi-Client Tenant Isolation, Token RBAC & Centralized Asset Inventory (`M34–M36`), Workflows & Schedules (`M37–M38`), Distributed Worker Sharding (`M39`), Threat Intel (`M40`), Expanded SIEM CEF/SARIF/LEEF/OCSF & Ticketing (`M41`), `/api/v1/*` Web Workbench (`M17`, `M42`), Policy-as-Code Fail-Closed Gates (`M19`, `M47`), Cryptographic Workspace Sealing (`M20`, `M48`), Offline Ollama Prompt-Injection-Hardened Triage (`M14`, `M49`), SQLite WAL Backup/Restore (`M15`, `M43`), and Self-Security / CycloneDX SBOM / Signed Releases (`M44–M45`, `M50`).

---

## Quick Installation (Windows PowerShell)

```powershell
# 1. Create and activate Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install production dependencies and TIRtcp
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install --no-deps -e .

# 3. Verify installation, self-security, and test suite
powershell -ExecutionPolicy Bypass -File scripts\verify_release_acceptance.ps1
```

---

## Quick Usage Examples

### Thick-Client Offline Assessment
```powershell
.\.venv\Scripts\python.exe -m analyzer.tirtcp `
  --target .\test_scenarios\pe_samples\ `
  --compliance bfsi `
  --engagement-id ENG-CLIENT-001 `
  --no-active-probe `
  --sbom `
  --output .\reports\thick_client_run
```

### Offline TIRnet + TIRad + M21–M50 Enterprise Run
```powershell
.\.venv\Scripts\python.exe -m analyzer.tirtcp `
  --target .\test_scenarios\catalog.yaml `
  --tirnet-profile airgapped_offline `
  --tirnet-snapshot-json .\evidence\tirnet_host_snapshot.json `
  --tirad-offline-bundle .\evidence\ad_snapshot.json `
  --entra-snapshot-json .\evidence\entra_snapshot.json `
  --segmentation-json .\evidence\segmentation_snapshot.json `
  --threat-intel-json .\config\threat_intel_sample.json `
  --history-db .\data\tir_history.db `
  --policy-gate strict_production `
  --seal-evidence `
  --export-evidence-zip `
  --output .\reports\infra_run
```

### Launch Loopback Web Workbench & Versioned API (`/api/v1/*`)
```powershell
.\.venv\Scripts\python.exe -m analyzer.tirtcp `
  --target .\test_scenarios\catalog.yaml `
  --tirnet-snapshot-json .\evidence\tirnet_host_snapshot.json `
  --history-db .\data\tir_history.db `
  --serve-ui --ui-port 8765 --ui-token "<YOUR-STRONG-TOKEN>" `
  --output .\reports\ui_run
```

### Portable Release Build & Standalone Maintenance Commands
```powershell
# Build portable dist\TIRtcp_win64\tirtcp.exe & tirtcp-collector.exe
powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1

# Verify cryptographic workspace seal
.\.venv\Scripts\python.exe -m analyzer.tirtcp --verify-seal .\reports\infra_run

# Backup & restore SQLite engagement DB
.\.venv\Scripts\python.exe -m analyzer.tirtcp --backup-db .\data\tir_history.db --backup-dir .\backups
.\.venv\Scripts\python.exe -m analyzer.tirtcp --restore-db .\backups\<backup>.db --history-db .\data\tir_history.db

# Run TIRtcp self-security assessment & export CycloneDX dependency SBOM
.\.venv\Scripts\python.exe -m analyzer.tirtcp --self-security-check
.\.venv\Scripts\python.exe -m analyzer.tirtcp --platform-sbom docs\THIRD_PARTY_SBOM.cdx.json
```

---

## Key Documentation & Release Artifacts

- **Consolidated Architecture:** [docs/ARCHITECTURE_V1.md](docs/ARCHITECTURE_V1.md)
- **Master Feature Matrix (`TC-01–TC-12` + `M1–M50`):** [docs/MASTER_FEATURE_MATRIX_V1.md](docs/MASTER_FEATURE_MATRIX_V1.md)
- **Consolidation & Verification Record:** [docs/CONSOLIDATION_RECORD_V1.md](docs/CONSOLIDATION_RECORD_V1.md)
- **Release Rollback, Dependencies & Limitations:** [docs/RELEASE_ROLLBACK_V1.md](docs/RELEASE_ROLLBACK_V1.md)
- **CycloneDX 1.5 Dependency SBOM:** [docs/THIRD_PARTY_SBOM.cdx.json](docs/THIRD_PARTY_SBOM.cdx.json)
- **End-User Operational Manual & Training Suite:** [TIRtcp_Documentation/](TIRtcp_Documentation/)
