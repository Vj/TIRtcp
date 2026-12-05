# Chapter 2 — Complete Feature-Wise Operational Execution Guides

Every implemented capability in **TIRtcp v1.0.0** is documented below with all 15 operational items: name, purpose, security assessment performed, when to use, prerequisites, inputs, step-by-step execution, exact command, parameter explanations, expected output, output location, result interpretation, PASS/FAIL/WARNING/ERROR meanings, troubleshooting, and verified sample figures.

*(See interactive per-domain HTML chapters under `..\04_Feature_Guides\` for copyable cards and expanded workflows.)*

---

## Feature Area 1 — Static Binary, Authenticode, Frameworks & Supply-Chain Analysis (`TC-02`–`TC-07`)

1. **Feature Name:** Offline Thick-Client Static Security, SCA & Decompilation Audit (`analyzer\modules\static_audit\`)
2. **Purpose:** Evaluates desktop executables, DLLs, `.NET` assemblies, Electron `app.asar` bundles, Qt `.rcc` assets, and Android companion `.apk` files without running untrusted code.
3. **Security Assessment Performed:** Checks ASLR/High-Entropy ASLR/DEP/CFG/CET/SafeSEH, offline PKCS#7 Authenticode signatures & chains, embedded credentials/secrets/tokens, hardcoded API keys/PII, C/C++ bundled DLL fingerprinting + offline OSV/KEV/EPSS SCA, Electron `webPreferences` (`nodeIntegration`/`contextIsolation`/`sandbox`), and SAST anti-patterns.
4. **When to Use:** On every thick-client build onboarding or pre-release security gate before dynamic execution.
5. **Prerequisites & Dependencies:** Core `tirtcp.exe` (uses built-in `pefile`, `dnfile`, `asn1crypto`, `config\offline_vulns.json`); optional `ilspycmd`/`jadx`/`semgrep` on `PATH` for deeper decompiled SAST.
6. **Required Inputs:** `--target <path_to_exe_or_folder>`, optional `--companion-apk`, `--docker-inspect`, `--image-tar`, `--qr-samples`, `--compliance`.
7. **Step-by-Step Execution:** Set `$env:PYTHONIOENCODING = "utf-8"`, confirm target path with `Test-Path`, run `tirtcp.exe` with `--no-active-probe --sbom --pdf`, then open generated HTML/PDF.
8. **Exact Command:**
   ```powershell
   .\dist\TIRtcp_win64\tirtcp.exe --target .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\unsigned_client_stub.exe --compliance bfsi --engagement-id ENG-STATIC-01 --no-active-probe --sbom --pdf --output .\reports\static01
   ```
9. **Parameters:** `--target` (target artifact), `--compliance bfsi` (enables PCI DSS v4.0 + RBI DPSC mapping), `--no-active-probe` (disables outbound connections), `--sbom` (CycloneDX 1.5), `--pdf` (PDF export), `--output` (result directory).
10. **Expected Output:** Console summary displaying Phase 0–3 stage progress, Status Breakdown, Risk Score (`0–100`), and exit code `0` (or `2` if `--fail-on` threshold triggers).
11. **Generated Output Location:** `.\reports\static01\tirtcp_<name>.html`, `.pdf`, `.json`, `.sarif`, `_sbom.cdx.json`.
12. **Interpretation:** Review `Fail` cards for missing Authenticode (`TCP-SIG-001`), missing `CFG`/`ASLR` (`TCP-BIN-001`), or vulnerable bundled libraries (`TCP-SCA-001`). Check Section 6-Surface Coverage Matrix.
13. **Status Identification:** `Verified Pass` = mitigation enabled/valid; `Fail` = weakness found; `Tooling Gap` (warning badge) = optional external decompiler not installed; `ExitCode 1` = invalid input error.
14. **Troubleshooting:** If `--target` fails with `[!] Input Error`, check quotes around paths containing spaces. If PDF fails on Python source mode without GTK3, use `dist\TIRtcp_win64\tirtcp.exe`.
15. **Sample Output & Visual Figure:** See `09_Screenshots\Fig_02_ThickClient_Audit_Execution.png` & `Fig_03_ThickClient_HTML_Report.png`.

---

## Feature Area 2 — Dynamic Analysis, Procmon DLL Hijack, State Diff & Authorized Memory/Frida (`TC-08`, `TC-09`, `TC-11`)

1. **Feature Name:** Runtime & Host Behavior Auditing (`host_offline\`, `runtime_gated\`, `runtime_memory\`, `runtime\`)
2. **Purpose:** Proves runtime DLL search-order hijacking, post-installation registry/file persistence, exposed host ACLs/firewall/Named Pipes, Frida API crypto/pinning traces, and post-logout memory retention of secrets.
3. **Security Assessment Performed:** Correlates Procmon CSV misses against writable directories, checks SDDL ACLs (`icacls`), scans `.dmp` process memory dumps for QA canary strings, and audits Frida hook logs for unencrypted DPAPI/WinHTTP calls.
4. **When to Use:** Phase 3–4 dynamic thick-client testing on an authorized QA/lab VM.
5. **Prerequisites:** Exported `procmon.csv`, `tirtcp-collector.exe` `host_evidence.json`, `dynamic_capture.ps1` `state_diff.json`, or post-logout `.dmp` + explicit **`--authorized`** authorization flag.
6. **Exact Command:**
   ```powershell
   .\dist\TIRtcp_win64\tirtcp.exe --target .\app\Client.exe --evidence .\host_evidence.json --procmon-csv .\sample_procmon.csv --state-diff .\state_diff.json --memory-dump .\post_logout.dmp --canary-markers "CanaryToken#2026" --authorized --output .\reports\dyn01
   ```
7. **Expected Output & Interpretation:** `Retention Evidence` findings prove session secrets lingered in RAM after logout (`TCP-MEM-001`); `TCP-HOST-002` proves user-writable DLL hijack paths; `TCP-IPC-002` flags permissive Named Pipes.
8. **PASS / FAIL / ERROR Boundaries:** Without `--authorized`, console shows `Runtime Auth Gate : LOCKED (Offline/Static Only)` and safely refuses memory/Frida active scanning.
9. **Sample Reference:** Tested with `sample_procmon.csv` in `Fig_02_ThickClient_Audit_Execution.png` (`TCP-IPC-002` & Procmon correlation).

---

## Feature Area 3 — Network & Internal Infrastructure Assessment (`TIRnet`: `M1`, `M2`, `M7`–`M9`, `M11`, `M29`–`M33`)

1. **Feature Name:** TIRnet Internal Network, Endpoint Baseline, Segmentation, DNS, Remote Mgmt & Database/Middleware Audit (`analyzer\modules\tirnet\`)
2. **Purpose:** Audits internal servers, workstations, SMB, TLS certificates, NTLM relay exposure, patch/KB EOL levels, LSASS/Credential Guard/LAPS endpoints (`M29`), Tier-0 firewall segmentation (`M30`), DNSSEC/LLMNR (`M31`), WinRM/RDP/DCOM (`M32`), and MSSQL/PG/Redis/Tomcat/IIS (`M33`).
3. **When to Use:** Internal infrastructure assessments, pre-audit server hardening reviews, or air-gapped network snapshot evaluations.
4. **Prerequisites & Safety Boundary:** Defaults strictly to `--assessment-mode unauth` (read-only). Live sweeps MUST include `--tirnet-allowlist <CIDR>`. Offline sweeps use `--tirnet-profile airgapped_offline --tirnet-snapshot-json <file>`.
5. **Exact Offline Command:**
   ```powershell
   .\dist\TIRtcp_win64\tirtcp.exe --target .\scope_targets.txt --tirnet-profile airgapped_offline --tirnet-snapshot-json .\sample_net_snapshot.json --segmentation-json .\sample_segmentation_snapshot.json --output .\reports\net01
   ```
6. **Output Location & Interpretation:** `.\reports\net01\tirnet_tirad\tirnet_tirad_executive.html` (0–100 Internal Security Score) & `tirnet_tirad_technical.html` (`TIRNET-WIN-*`, `TIRNET-SEG-*`, `TIRNET-DNS-*`, `TIRNET-RMGMT-*`, `TIRNET-DB-*`, `TIRNET-MW-*`).
7. **Sample Output:** See `09_Screenshots\Fig_04_TIRnet_TIRad_CLI_Execution.png` and `Fig_05_Executive_Security_Report.png`.

---

## Feature Area 4 — TCP, Wire-Protocol PCAP & IPC Channel Analysis (`TC-09`, `TC-10`)

1. **Feature Name:** Wire Dissectors & IPC Surface Analyzer (`network_protocol\`, `host_offline\ipc_*.py`)
2. **Purpose:** Inspects raw packet captures (`PCAP`/`PCAPNG`), TLS handshakes/JA3 fingerprints, custom URI handlers, and Named Pipes.
3. **Security Assessment Performed:** Flags cleartext credentials/tokens across HTTP, MSSQL TDS, PostgreSQL, MQTT, and HTTP/2/gRPC (`TCP-NET-001`), legacy SSLv3/TLS 1.0/1.1, and insecure IPC pipes.
4. **Exact Command:**
   ```powershell
   .\dist\TIRtcp_win64\tirtcp.exe --target .\unsigned_client_stub.exe --pcap .\cleartext_http.pcap --no-active-probe --output .\reports\tcp01
   ```
5. **Interpretation:** `TCP-NET-001` lists destination socket, redacted payload preview, CWE-319 mapping, and TLS upgrade guidance. If external PCAP tools fail, verify Npcap is installed for live captures; offline `.pcap`/`.pcapng` parsing requires only bundled `scapy`/`dpkt`.

---

## Feature Area 5 — Active Directory, Entra Hybrid & Threat Intelligence (`TIRad`: `M3`–`M6`, `M13`, `M18`, `M26`–`M28`, `M40`, `M46`, `M14`/`M49`)

1. **Feature Name:** TIRad Identity Security, Multi-Hop Tier-0 Attack Paths, Threat Intel (`M40`) & Hardened Offline Ollama Triage (`M14`/`M49`)
2. **Purpose:** Audits LDAP/LDAPS signing/CBT, read-only Kerberos SPN/AS-REP, GPO/SYSVOL `GptTmpl.inf` & GPP `cpassword`, ADCS ESC1–ESC16, Entra ID Seamless SSO/Conditional Access (`M26`), Leaver/AdminCount/gMSA lifecycle (`M28`), multi-hop Tier-0 attack paths with per-edge confidence (`M18`/`M46`), KEV/EPSS enrichment (`M40`), and prompt-injection-hardened offline AI executive summaries (`M14`/`M49`).
3. **Exact Air-Gapped Command:**
   ```powershell
   .\dist\TIRtcp_win64\tirtcp.exe --target .\scope_targets.txt --tirnet-profile airgapped_offline --tirad-offline-bundle .\sample_ad_snapshot.json --entra-snapshot-json .\sample_entra_snapshot.json --threat-intel-json .\config\threat_intel_sample.json --output .\reports\ad01
   ```
4. **Collect Offline AD Bundle First Inside Domain:** Run `.\scripts\collect_ad_offline.ps1 -OutDir .\ad_offline` on a domain-joined workstation (100% read-only; no ticket dumping or coercion).
5. **Output Interpretation:** Check `tirnet_tirad_technical.html` for ADCS (`TIRAD-ADCS-*`), Entra (`TIRAD-ENTRA-*`), Lifecycle (`TIRAD-LIFE-*`), and `attack_paths.json` / embedded SVG showing `confirmed_tier0_path_count` vs `potential_tier0_path_count`.

---

## Feature Area 6 — Compliance Mapping, Policy-as-Code Gates & Coverage Gates (`M19`, `M47`, `TC-12`)

1. **Feature Name:** Regulatory Compliance Mapper & Fail-Closed Policy Gate Engine (`compliance_loader.py`, `policy_gate.py`, `coverage.py`)
2. **Purpose:** Maps findings against CWE, OWASP ASVS/MASVS, ISO/IEC 27001:2022, NIST CSF/800-53, CIS v8, India DPDP, PCI DSS v4.0.1, and RBI DPSC, and enforces CI/CD fail-closed release blocking.
3. **Exact Command:**
   ```powershell
   .\dist\TIRtcp_win64\tirtcp.exe --target .\scope.txt --tirnet-snapshot-json .\sample_net_snapshot.json --compliance bfsi --policy-gate strict_production --output .\reports\gate01
   ```
4. **Result Identification:** Exit code `0` = gate passed; Exit code `2` = policy gate failed (`[!] Policy gate 'strict_production' failed -> exit 2` — see `09_Screenshots\Fig_07_Failed_Execution_and_PolicyGate_Error.png`).

---

## Feature Area 7 — SQLite Engagement Database, RBAC, Multi-Client Workflows, Sealing & Recovery (`M15`, `M17`, `M20`, `M34`–`M39`, `M42`–`M48`, `M50`)

1. **Feature Name:** Enterprise Database, Tenant RBAC Workbench (`/api/v1/*`), Cryptographic Sealing & DB Backup/Recovery
2. **Purpose:** Tracks multi-run trends across client tenants (`--client-id`), exposes Bearer-protected RBAC REST routes (`/api/v1/runs`, `/api/v1/clients`, `/api/v1/assets`, `/api/v1/workflows`, `/api/v1/schedules`, `/api/v1/distributed/tasks`), seals workspace deliverables (`SEAL_MANIFEST.json`), and performs SHA-256/HMAC SQLite backup & recovery.
3. **Key Commands:**
   - Persist + Seal: `tirtcp.exe --target .\scope.txt --tirnet-snapshot-json .\net.json --history-db .\data\tir.db --client-id ACME --seal-evidence --output .\reports\run1`
   - Verify Seal: `tirtcp.exe --verify-seal .\reports\run1\tirnet_tirad`
   - Backup DB: `tirtcp.exe --backup-db .\data\tir.db --backup-dir .\backups`
   - Restore DB: `tirtcp.exe --restore-db .\backups\<file>.db --history-db .\data\tir.db`
   - Launch UI: `tirtcp.exe ... --history-db .\data\tir.db --serve-ui --ui-port 8765 --ui-token "$env:TIRTCP_UI_TOKEN"`
4. **Sample Figures:** `09_Screenshots\Fig_08_Web_Workbench_Dashboard.png`, `Fig_09_Trend_Dashboard_and_MultiRun_Delta.png`, `Fig_10_Database_Backup_Restore_and_Seal.png`.

---

## Feature Area 8 — Finding Validation, Evidence ZIP, False Positives, Risk Scoring, Remediation & SIEM/Ticketing (`M10`, `M16`, `M21`–`M25`, `M41`)

1. **Feature Name:** M21–M25 Intelligence Suite, Reporting & SIEM/Ticketing Exports (`finding_validator.py`, `evidence_intelligence.py`, `false_positive_manager.py`, `risk_scoring.py`, `remediation_verifier.py`, `siem_exporter.py`, `ticketing_connector.py`)
2. **Purpose:** Validates finding confidence, builds SHA-256 evidence ZIPs (`--export-evidence-zip`), tracks time-bound suppressions (`--strict-suppression`), computes 7-factor contextual risk (`--compensating-controls`), verifies remediation closures against `--tirnet-previous-json`, and exports CEF/SARIF/LEEF v2.0/OCSF & Jira/ServiceNow/GitHub tickets (`--ticket-export`).
3. **Exact Command:**
   ```powershell
   .\dist\TIRtcp_win64\tirtcp.exe --target .\scope.txt --tirnet-snapshot-json .\net_v2.json --tirnet-previous-json .\run1\tirnet_tirad\tirnet_tirad_report.json --export-evidence-zip --compensating-controls mfa_enforced --strict-suppression --ticket-export jira --output .\reports\retest01
   ```
4. **Verification Artifacts:** `validation_summary.json`, `evidence_intelligence_bundle.zip`, `false_positive_governance.json`, `advanced_risk_summary.json`, `remediation_verification.json`, `tickets_jira.json`, `tirnet_tirad_findings.ocsf.json`.
