# TIRtcp v1.0.0 — Complete Command Execution Reference

**Executable Options:** Either `.\dist\TIRtcp_win64\tirtcp.exe` (standalone Windows binary) OR `.\.venv\Scripts\python.exe -m analyzer.tirtcp` (Python source execution).

---

## 1. Anatomy of a Standard TIRtcp Command (Section 7 Walkthrough)

**Example Command (Tested on Windows 10/11 PowerShell):**
```powershell
python -m analyzer.tirtcp --target .\app\Client.exe --compliance bfsi --sbom --pdf --output .\reports\eng01
```

**Parameter-by-Parameter Explanation:**
- `python` — Executes the active Python interpreter (`.venv\Scripts\python.exe` when activated).
- `-m` — Tells Python to execute an installed library module rather than a script path.
- `analyzer.tirtcp` — Core TIRtcp assessment orchestrator module (`tirtcp.exe` wraps this directly).
- `--target` — **(Mandatory unless running standalone maintenance flags)** Path to a binary (`.exe`/`.dll`/`.asar`/`.apk`), application install directory, or target scope file (`scope.txt`).
- `--compliance` — Selects compliance framework mapping: `general` (default: CWE, ASVS, MASVS, DPDP, CERT-In) or `bfsi` (adds PCI DSS v4.0.1 and RBI Digital Payment Security Controls).
- `--sbom` — Exports a CycloneDX 1.5 JSON Software Bill of Materials (`*_sbom.cdx.json`) alongside findings.
- `--pdf` — Generates a print-ready PDF report alongside HTML/JSON/SARIF (uses WeasyPrint).
- `--output` — Sets output folder path (default: `.\reports`).

---

## 2. Complete Parameter Catalog

### A. Core & Scope Guardrails
| Flag | Values / Type | Default | Description |
|---|---|---|---|
| `--target` | Path | *Mandatory for scans* | Target thick-client file/directory or scope file (`scope.txt`). |
| `--compliance` | `general` \| `bfsi` | `general` | Regulatory & security mapping scope. |
| `--engagement-id` | String | Auto / None | Audit reference ID shown in HTML/PDF headers, SARIF, and DB runs. |
| `--operator` | String | None | Assessor identifier recorded in authorization logs. |
| `--authorized` | Switch | `False` | Unlocks Phase 4 active/runtime modules (`--memory-dump`, `--runtime-hooks`, `--launch-target`). |
| `--scope-file` | Path | None | Allowlist of approved hostnames, wildcards, or CIDRs for TLS/HTTP probing. |
| `--no-active-probe` | Switch | `False` | Guarantees strictly offline run with zero outbound TCP/TLS sockets. |
| `--live-host` | Switch | `False` | Evaluates live filesystem ACLs directly on `--target` (`icacls`/SDDL). |
| `--stage-timeout` | Integer (sec) | `120` | Maximum execution timeout per parallel Phase 1 analyzer stage. |
| `--output` | Directory Path | `./reports` | Destination folder for generated HTML, PDF, JSON, SARIF, CSV, and `tirnet_tirad/`. |

### B. Thick-Client Artifacts & Evidence Inputs (Phases 0–4)
| Flag | Required With | Purpose |
|---|---|---|
| `--evidence <host_evidence.json>` | None | Consumes offline Windows ACL/registry/firewall snapshot from `tirtcp-collector.exe`. |
| `--pcap <capture.pcapng>` | None | Inspects wire protocols (HTTP, MSSQL TDS, PG, MQTT, HTTP/2/gRPC) and TLS SNI/ciphers. |
| `--procmon-csv <trace.csv>` | None | Correlates static IAT against Process Monitor CSV to prove DLL search-order hijacking. |
| `--state-diff <state_diff.json>` | None | Audits pre/post install filesystem & registry persistence diffs (`scripts\dynamic_capture.ps1`). |
| `--memory-dump <post_logout.dmp>` | **`--authorized`** | Scans diagnostic process dump for retained session tokens/canaries. |
| `--canary-markers <m1> <m2>` | `--memory-dump` | QA synthetic secret markers used during logout memory zeroization checks. |
| `--runtime-hooks <runtime_hooks.json>` | **`--authorized`** | Audits Frida runtime trace from `scripts\frida_hook_harness.py`. |
| `--docker-inspect <json>` / `--image-tar <tar>` | None | Audits Docker container runtime config & image tar layers. |
| `--companion-apk <app.apk>` | None | Audits companion Android mobile APK & native `.so` hardening. |
| `--qr-samples <file>` | None | Evaluates Shannon entropy and predictability of pairing tokens. |
| `--semgrep-rules <path>` / `--mitm-log <file>` / `--browser-audit-json <file>` | None | Consumes decompiled SAST rules, MITM HTTP captures, or Playwright session audits. |

### C. Gating, Coverage, Baseline Retest & CI/CD
- `--fail-on {none,low,medium,high,critical}` — Exit code `2` if any Fail/Retention finding reaches threshold.
- `--policy-gate <name>` — Fail-closed Policy-as-Code gate (`baseline_audit`, `strict_production`, `bfsi_regulated`) from `config\tirnet_policy_gate.yaml`.
- `--confirmed-only`, `--min-coverage <0-100>`, `--signoff-gaps` — Controls client deliverable readiness and 6-surface attack inventory checks.
- `--baseline-report <json>` / `--retest-baseline <json>` / `--tirnet-previous-json <json>` — Retest delta comparison & M25 closure proof.

### D. TIRnet, TIRad, Enterprise Governance & Product Security (`M1`–`M50`)
- `--assessment-mode {unauth,auth,active-validate}` *(default `unauth`)*
- `--tirnet-profile`, `--tirnet-subnet`, `--tirnet-allowlist`, `--tirnet-workers`, `--tirnet-timeout`, `--tirnet-resume`
- `--tirnet-snapshot-json <file>`, `--tirad-offline-bundle <file|dir>`, `--tirad-sysvol-dir <dir>`, `--tirad-dc <host>`, `--tirad-domain <dns>`
- `--entra-snapshot-json <file>` (`M26`), `--segmentation-json <file>` (`M30`)
- `--evidence-max-age-days <N>` (`M21`), `--evidence-repo <dir>` & `--export-evidence-zip` (`M22`)
- `--tirnet-triage-json <file>` & `--strict-suppression` (`M23`), `--risk-config <yaml>` & `--compensating-controls <list>` (`M24`)
- `--client-id <tenant>` (`M34`), `--threat-intel-json <file>` (`M40`), `--worker-result <file>` (`M39`), `--ticket-export {jira,servicenow,github}` (`M41`)
- `--seal-evidence`, `--seal-key <secret>`, `--verify-seal <dir>` (`M20`/`M48`)
- `--history-db <sqlite.db>`, `--serve-ui`, `--ui-port <port>`, `--ui-token <token>` (`M15`/`M17`/`M42`)
- `--webhook-url <url>`, `--webhook-min-severity {critical,high,medium,low}` (`M16`)
- `--ai-triage`, `--ollama-url <url>`, `--ollama-model <name>` (`M14`/`M49`)
- `--backup-db <db>` + `--backup-dir <dir>`, `--restore-db <bak>` + `--history-db <db>` (`M43`)
- `--self-security-check`, `--platform-sbom <out.json>` (`M44`)

---

## 3. Valid Command Combinations

### Basic Execution — Offline Thick Client
```powershell
.\dist\TIRtcp_win64\tirtcp.exe --target .\app\Client.exe --no-active-probe --engagement-id ENG-001 --output .\reports\basic
```

### Advanced Execution — Full Offline Infrastructure + Governance + Sealing
```powershell
.\dist\TIRtcp_win64\tirtcp.exe `
  --target .\scope.txt `
  --tirnet-profile airgapped_offline `
  --tirnet-snapshot-json .\sample_net_snapshot.json `
  --tirad-offline-bundle .\sample_ad_snapshot.json `
  --entra-snapshot-json .\sample_entra_snapshot.json `
  --segmentation-json .\sample_segmentation_snapshot.json `
  --threat-intel-json .\config\threat_intel_sample.json `
  --history-db .\data\tir_history.db `
  --client-id CLIENT-ACME `
  --seal-evidence --export-evidence-zip --ticket-export jira `
  --output .\reports\infra_full
```

---

## 4. Real Tested Incorrect Commands, Exact Errors & Corrections

| Mistake | Tested Incorrect Command | Actual Observed Error / Exit Code | Corrected Command |
|---|---|---|---|
| **Missing Target File** | `tirtcp.exe --target .\does_not_exist.exe` | `[!] Input Error: Target path does not exist` (**Exit 1**) | Verify file path exists with `Test-Path`, then pass valid `--target`. |
| **Seal Check on Wrong Parent Folder** | `tirtcp.exe --verify-seal .\reports\infra_run` | `{"error": "SEAL_MANIFEST.json not found in ...\infra_run"}` (**Exit 2**) | Point `--verify-seal` to the `tirnet_tirad` subfolder: `tirtcp.exe --verify-seal .\reports\infra_run\tirnet_tirad` |
| **Runtime Memory Scan Without Auth Flag** | `tirtcp.exe --target .\app.exe --memory-dump .\post.dmp` | `Runtime Auth Gate : LOCKED (Offline/Static Only)` — memory scan gated | Add explicit written approval switch: `--authorized --memory-dump .\post.dmp` |
| **Using Bash `&&` in Windows PowerShell 5.1** | `tirtcp.exe --self-security-check && tirtcp.exe --help` | PowerShell parser error (`Token '&&' is not a valid statement separator`) | Use PowerShell semicolon `;`: `tirtcp.exe --self-security-check; tirtcp.exe --help` |
| **Running `--restore-db` Without Target `--history-db`** | `tirtcp.exe --restore-db .\backups\bak.db` | Refuses overwrite without explicit `--history-db` destination path | Pass both flags: `tirtcp.exe --restore-db .\backups\bak.db --history-db .\data\tir_history.db` |

---

## 5. Standard Output Directory Layout

```text
<output>/
├── tirtcp_<target>.html              # Interactive thick-client report
├── tirtcp_<target>.pdf               # Thick-client PDF report (with --pdf)
├── tirtcp_<target>.json              # Full JSON findings
├── tirtcp_<target>.sarif             # SARIF v2.1.0 CI integration feed
├── tirtcp_<target>_sbom.cdx.json     # CycloneDX 1.5 dependency SBOM (with --sbom)
└── tirnet_tirad/                     # Generated when TIRnet/TIRad/M21-M50 flags run
    ├── tirnet_tirad_executive.html & .pdf
    ├── tirnet_tirad_technical.html & .pdf   # Includes embedded AD Attack-Path SVG
    ├── tirnet_tirad_report.json & .csv
    ├── attack_paths.json                    # Tier-0 attack paths & chokepoints
    ├── validation_summary.json              # M21 multi-method validation & staleness
    ├── evidence_intelligence_bundle.json/.zip
    ├── false_positive_governance.json       # M23 suppressions & auto-reopens
    ├── advanced_risk_summary.json           # M24 7-factor contextual risk scores
    ├── remediation_verification.json        # M25 baseline retest diff & closure proof
    ├── tickets_<jira|servicenow|github>.json
    └── SEAL_MANIFEST.json                   # M20/M48 SHA-256/HMAC integrity seal
```
