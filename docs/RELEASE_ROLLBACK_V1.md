# TIRtcp v1.0.0 — Release Rollback, Support & Operational Boundaries

**Product:** TIRtcp  
**Version:** `1.0.0` (Internal Engine Lineage: `4.5.0`)  
**Release Branch:** `release/v1.0.0`  

---

## 1. Supported Operating Systems & Runtime Environments

| Environment | Role | Support Status | Notes |
|---|---|---|---|
| **Windows 10 / 11 (x64)** | Primary Analyst Workstation & Assessment Runner | **Supported (Primary)** | Full Python `.venv` source execution and standalone PyInstaller `dist\TIRtcp_win64\tirtcp.exe` execution verified. |
| **Windows Server 2019 / 2022 (x64)** | Domain-Joined / Lab Runner & Offline AD Collection | **Supported** | Offline collector `scripts\collect_ad_offline.ps1` and `tirtcp-collector.exe` designed for read-only collection on domain hosts. |
| **Linux / WSL2 (Ubuntu / Debian x64)** | Offline Analysis / CI Runner | **Supported (Analysis & CI Only)** | Python CLI (`python3 -m analyzer.tirtcp`), offline JSON/PCAP/AD bundle analysis, Web Workbench, SIEM export, and `scripts/run_selftest.sh` supported. Windows-specific APIs (`winreg`, DPAPI, `icacls`) degrade gracefully or require Windows collector artifacts. |

---

## 2. Production Dependencies & External Utilities

### Python Core & Analysis Dependencies (`requirements.txt` & `pyproject.toml`)
- `PyYAML>=6.0.1,<7.0` (Apache-2.0 / MIT-like)
- `dnfile>=0.15.0` (MIT — .NET metadata & P/Invoke inspection)
- `asn1crypto>=1.5.1` (MIT — Offline PKCS#7 Authenticode & X.509 certificate inspection)
- `pefile>=2023.2.7` (MIT — Portable Executable header, mitigation, import & resource parsing)
- `scapy>=2.5.0` (GPLv2 — PCAP/PCAPNG packet capture dissection)
- `dpkt>=1.9.8` (BSD-3-Clause — Fast packet & stream reassembly)
- `weasyprint>=62.0` (BSD-3-Clause — Offline HTML-to-PDF rendering; optional if PDF export is omitted)
- `pytest>=8.0.0` (MIT — Automated test suite)
- `pyinstaller>=6.10.0` (GPL-2.0-with-bootloader-exception — Portable Windows executable bundling)

*Full dependency bill of materials is recorded in `docs/THIRD_PARTY_SBOM.cdx.json` (`37` CycloneDX 1.5 components, `0` offline known vulnerabilities).*

### Optional External Utilities (Documented, Not Required for Core Offline Pipeline)
- **Local Ollama (`http://127.0.0.1:11434`):** Optional offline LLM narrative triage (`--ai-triage`). Deterministic fallback narrative executes automatically when Ollama is unavailable.
- **Process Monitor (`Procmon.exe`):** Exported CSV trace (`--procmon-csv`) enables runtime DLL hijacking correlation.
- **Frida CLI / Python bindings (`frida-tools`):** Optional runtime API trace collection via `scripts/frida_hook_harness.py` -> `--runtime-hooks`.
- **Playwright / Chromium (`playwright`):** Optional browser session audit helper (`scripts/browser_session_audit.py` -> `--browser-audit-json`).
- **ILSpy (`ilspycmd`) / JADX (`jadx`) / Semgrep:** Optional external decompilers & SAST rules consumed via `--semgrep-rules` if installed on `PATH`.

---

## 3. Known Limitations (`v1.0.0`)

1. **Independent Third-Party Validation Gate:** Pre-release automated unit, integration, API, RBAC, DB migration, security, performance, and offline validation suites pass inside the repository lab environment. Formal sign-off for **Release Candidate (`v1.0.0-rc1`)** requires independent third-party tester execution (`First_Official_Production_Release.txt` Section 14, criteria 12–13) and controlled live Active Directory Domain Controller verification before organizational rollout.
2. **Legacy Tag Naming:** Git tag `v1.0.0` already existed from an early prototype phase (`2025/2026`). Per Section 12, history is preserved unmodified; the consolidated official production release uses branch `release/v1.0.0` and tags `v1.0.0-rc1` / `prod-v1.0.0` while all binary/code/UI/SBOM artifacts report product version **`1.0.0`**.
3. **Host-Specific Windows Modules on Non-Windows Runners:** Live `icacls`/SDDL, Windows Registry, Firewall, and DPAPI Vault operations require a Windows host or pre-collected `--evidence` / `--tirnet-snapshot-json` bundles from `collector/collect_host.py` or `scripts/collect_ad_offline.ps1`.
4. **Live Unmocked External Threat Intel:** Online NVD/OSV API enrichment requires outbound HTTPS; air-gapped environments use `config/offline_vulns.json` and `--threat-intel-json` cleanly without network calls.
5. **Single-Command Installer GUI:** No interactive `.msi`/NSIS GUI wizard is shipped in `1.0.0` (**Planned** for future maintenance if required); deployment uses the portable `dist\TIRtcp_win64\` ZIP/folder bundle, `scripts\deploy_and_recover.ps1`, or clean Python `.venv` setup.

---

## 4. Rollback & Recovery Procedure

### Scenario A — Rollback Application Binaries / Source Version
1. Identify the active deployment tag/commit:
   ```powershell
   git log -n 5 --oneline
   git tag -l
   ```
2. Before reverting application binaries, take a verified backup of the production SQLite engagement database (`tir_history.db`):
   ```powershell
   .\.venv\Scripts\python.exe -m analyzer.tirtcp --backup-db .\data\tir_history.db --backup-dir .\backups --seal-key "$env:TIRTCP_SEAL_KEY"
   ```
3. To revert from `prod-v1.0.0` / `v1.0.0-rc1` back to pre-consolidation baseline `v4.5.0`:
   ```powershell
   git checkout v4.5.0
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
   *(Or replace the portable `dist\TIRtcp_win64\` directory from the backed-up `v4.5.0` artifact archive and verify its `SHA256SUMS.txt`.)*

### Scenario B — Rollback or Recover Corrupted SQLite Engagement Database (`M43` / `M45`)
1. Locate the latest integrity manifest and `.db` backup inside `.\backups\` (`*_manifest.json` + `*_backup_*.db`).
2. Restore with cryptographic SHA-256 / HMAC and SQLite `PRAGMA integrity_check` verification:
   ```powershell
   .\.venv\Scripts\python.exe -m analyzer.tirtcp --restore-db .\backups\<backup_file>.db --history-db .\data\tir_history.db --seal-key "$env:TIRTCP_SEAL_KEY"
   ```
   *(TIRtcp automatically creates a pre-restore safety snapshot of the overwritten target database before replacement.)*
3. Alternatively use the Windows deployment & recovery helper:
   ```powershell
   .\scripts\deploy_and_recover.ps1 -Action Recover -BackupFile .\backups\<backup_file>.db -DbPath .\data\tir_history.db
   ```
4. Verify restored operational readiness:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\verify_release_acceptance.ps1
   ```
