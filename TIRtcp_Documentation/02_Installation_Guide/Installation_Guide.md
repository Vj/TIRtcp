# TIRtcp v1.0.0 — Technical Installation & Initial Configuration Guide

**Product:** TIRtcp — Cybersecurity Assessment Platform  
**Version:** `1.0.0` (Internal Engine Lineage: `4.5.0`)  
**Audience:** Security Engineers, Cybersecurity Assessment Team Leads, System Administrators

---

## 1. System & Hardware Requirements

| Resource | Minimum Requirement | Recommended (Production / Large Corporates) |
|---|---|---|
| **Operating System (Primary)** | Windows 10 (64-bit, Build 19041+) / Windows Server 2019 | Windows 11 (64-bit) / Windows Server 2022 |
| **Operating System (Analysis/CI)** | Ubuntu 22.04 LTS / Debian 12 / WSL2 | Ubuntu 24.04 LTS x64 |
| **CPU** | 4 vCPU (x64) | 8+ vCPU (for parallel Phase 1 & TIRnet sweeps) |
| **RAM** | 8 GB | 16 GB+ (when scanning large `.dmp` dumps or 1,000+ AD objects) |
| **Disk Space** | 5 GB free | 20 GB+ (for evidence repositories, ZIP archives & SQLite history) |
| **Python (Source Install)** | Python `3.10+` (`64-bit`) | Python `3.11` – `3.14` (`64-bit`) |
| **Portable EXE Install** | **No Python required** (`dist\TIRtcp_win64\tirtcp.exe`) | GTK3 runtime (only if optional PDF output via WeasyPrint is used from source) |

---

## 2. Choose Your Deployment Method

TIRtcp `1.0.0` ships in **two supported deployment formats** *(Note: an interactive `.msi` GUI setup wizard is **Planned** and not included in `1.0.0`)*:

1. **Method A — Portable Windows Binary Bundle (Zero Python Dependencies):** Copy `dist\TIRtcp_win64\` (`tirtcp.exe`, `tirtcp-collector.exe`, `config\`, `SHA256SUMS.txt`, `RELEASE_SIGNATURE.json`) to an isolated Windows assessment workstation.
2. **Method B — Python Virtual Environment Installation:** Recommended when running automated pytest gates, custom helper scripts (`scripts/*.py`), or Linux/WSL2 offline pipelines.

---

## 3. Environment-Specific Setup Commands (Copy-Paste Ready)

> [!CAUTION]
> Always match commands to the **exact terminal** listed below. PowerShell (`.\...`), Windows Command Prompt Batch (`.bat`), Linux/WSL/Git Bash (`.sh`), and Python (`python -m ...`) use different path and environment variable syntax.

### 3A. Windows PowerShell (`.ps1` / Primary Windows Terminal)

```powershell
# 1. Verify Python 64-bit installation
python --version

# 2. Navigate to the TIRtcp folder
Set-Location C:\Tools\TIRtcp

# 3. Allow local signed/unsigned scripts for this session if restricted
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 4. Create and activate the isolated virtual environment (.venv)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 5. Install pinned dependencies and TIRtcp in editable/local mode
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install --no-deps -e .

# 6. Verify UTF-8 console output (prevents Windows cp1252 encoding errors)
$env:PYTHONIOENCODING = "utf-8"

# 7. Run built-in installation & acceptance verification
.\scripts\deploy_and_recover.ps1 -Action VerifyInstall
powershell -ExecutionPolicy Bypass -File scripts\verify_release_acceptance.ps1
```

### 3B. Windows Command Prompt / Batch (`.bat`)

```bat
@echo off
cd /d C:\Tools\TIRtcp
python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install --no-deps -e .
set PYTHONIOENCODING=utf-8
.venv\Scripts\python.exe -m analyzer.tirtcp --self-security-check
```

### 3C. Linux / WSL2 / Git Bash Shell (`.sh`)

```bash
#!/usr/bin/env bash
set -euo pipefail
cd /opt/TIRtcp
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
pip install -r requirements.txt
pip install --no-deps -e .
export PYTHONIOENCODING=utf-8
bash scripts/run_selftest.sh
python3 -m analyzer.tirtcp --self-security-check
```

### 3D. Portable Windows EXE (`tirtcp.exe`) Verification (PowerShell)

```powershell
# Verify cryptographic SHA-256 hashes before first execution
Set-Location C:\Tools\TIRtcp\dist\TIRtcp_win64
Get-Content SHA256SUMS.txt
Get-FileHash .\tirtcp.exe -Algorithm SHA256
Get-FileHash .\tirtcp-collector.exe -Algorithm SHA256

# Run built-in self-security check using the standalone executable
$env:PYTHONIOENCODING = "utf-8"
.\tirtcp.exe --self-security-check
```

---

## 4. Third-Party Python Dependencies & Optional Utilities

### Core Python Packages (`requirements.txt`)
- `PyYAML>=6.0.1,<7.0` — Policy-as-Code, compliance maps, risk model, and profile loaders.
- `dnfile>=0.15.0` — `.NET` assembly metadata & P/Invoke auditing.
- `asn1crypto>=1.5.1` — Offline PKCS#7 Authenticode and X.509 certificate chain verification.
- `pefile>=2023.2.7` — Windows PE header, exploit mitigations (`ASLR`/`DEP`/`CFG`/`CET`), and IAT extraction.
- `scapy>=2.5.0` & `dpkt>=1.9.8` — Offline `PCAP`/`PCAPNG` and wire-protocol inspection.
- `weasyprint>=62.0` — HTML-to-PDF rendering (`--pdf`; also requires system Pango/GTK3 libraries on Windows when running from source).
- `pytest>=8.0.0` & `pyinstaller>=6.10.0` — Test suite and Windows `.exe` bundler.

### Optional External Tools (Only If Needed)
- **Process Monitor (`Procmon.exe`):** Export captures as CSV for `--procmon-csv` DLL search-order auditing.
- **ILSpy (`ilspycmd`), JADX (`jadx`), Semgrep:** Place on `PATH` for decompiled `.NET`/`Java` source SAST (`--semgrep-rules`).
- **Frida (`pip install frida-tools`):** Required only when running `scripts/frida_hook_harness.py` on an authorized test VM.
- **Playwright + Chromium:** Required only for `scripts/browser_session_audit.py` (`pip install playwright && playwright install chromium`).
- **Local Ollama (`http://127.0.0.1:11434`):** Optional loopback LLM service for `--ai-triage`.

---

## 5. Configuration Files, Environment Variables & Database Initialization

### Authoritative `config\` Files
| File | Purpose |
|---|---|
| `config\compliance_map.yaml` | Maps thick-client checks to CWE, OWASP ASVS/MASVS, DPDP, CERT-In, PCI DSS v4.0, and RBI DPSC. |
| `config\tirnet_tirad_compliance_map.yaml` | Maps `M1`–`M33` infrastructure/AD findings to ISO 27001:2022, NIST, CIS, PCI DSS, and RBI controls. |
| `config\offline_vulns.json` | Offline CVE/OSV/KEV/EPSS vulnerability database (`python scripts\update_vuln_db.py` refreshes offline). |
| `config\baselines.yaml` | Branch/target baseline expectations for thick-client hardening checks. |
| `config\tirnet_profiles.yaml` | Named scan profiles (`unauth_quick`, `airgapped_offline`, etc.). |
| `config\tirnet_policy_gate.yaml` | Fail-closed policy gates (`baseline_audit`, `strict_production`, `bfsi_regulated`). |
| `config\tirnet_risk_model.yaml` | 7-factor M24 risk weights (`asset_criticality`, `cvss`, `exploitability`, `exposure`, `confidence`, `impact`, `compensating_controls`). |
| `config\threat_intel_sample.json` | Offline KEV/EPSS/IOC/ATT&CK enrichment template (`--threat-intel-json`). |

### Recommended Environment Variables (PowerShell)
```powershell
$env:PYTHONIOENCODING = "utf-8"                  # Prevents cp1252 decode issues on Windows console
$env:TIRTCP_SEAL_KEY  = "<32-byte-random-hex>"   # Optional HMAC-SHA256 signing key for seals & DB backups
$env:TIRTCP_UI_TOKEN  = "<strong-bearer-token>"  # Bearer token protecting local Web Workbench REST API
```

### Initial SQLite Engagement Database Setup & Verification
TIRtcp uses embedded **SQLite** (no external PostgreSQL/MySQL server required). Passing `--history-db <path>` automatically initializes or upgrades schema versions `v1 -> v4` with `WAL` concurrency enabled (`20` operational tables).

```powershell
# Initialize a new database by running a baseline assessment or via Python module:
.\.venv\Scripts\python.exe -c "from pathlib import Path; from analyzer.core.tir_database import init_and_migrate_db; print('Schema version:', init_and_migrate_db(Path('data/tir_history.db')))"
```

---

## 6. RBAC Principals, Web API & Authentication Setup

1. Always bind `--serve-ui` to `127.0.0.1` (enforced by TIRtcp's loopback guardrail) and provide `--ui-token`:
   ```powershell
   .\tirtcp.exe --target .\scope.txt --tirnet-snapshot-json .\net.json --history-db .\data\tir_history.db --serve-ui --ui-port 8765 --ui-token "$env:TIRTCP_UI_TOKEN" --output .\reports\ui_run
   ```
2. Default role definitions across `/api/v1/*` and `analyzer/core/enterprise_manager.py`:
   - `admin`: Full access (client onboarding, RBAC policy, DB export/restore trigger, workflow override, all reads/writes).
   - `assessor`: Create engagements, run assessments, upload worker bundles, submit findings for review, generate reports.
   - `reviewer`: Validate findings (`M21`), approve/reject false-positive suppressions (`M23`), approve `EVIDENCE_REVIEW -> APPROVED` workflow state (`M37`).
   - `auditor`: Strict read-only inspection of runs, evidence manifests, SEAL verification, SIEM exports, and compliance matrices.
