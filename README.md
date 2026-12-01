# TIRtcp — Thick-Client Security & Compliance Scanner (v2.9.0 (Client-Ready Thick-Client Hardening & Pentest Suite)

**TIRtcp** is an offline-first, 4-phase security auditing and compliance verification engine built for enterprise Windows thick clients (`.NET`, Electron/Chromium, Java, and native `C/C++` PE binaries). It combines single-pass static binary intelligence, network wire-protocol inspection, managed framework & IPC auditing, and authorization-gated runtime hygiene into executive HTML, JSON, SARIF v2.1.0, and PDF reports.

---

## Key Capabilities

### Phase 0: Attack-Surface & Binary Intelligence
* **PE Profiling & Offline Authenticode Verification:** Identifies compiler toolchains, packers, capabilities, UAC manifest elevation (`requireAdministrator`), and verifies embedded PKCS#7 Authenticode digests and certificate chains offline.
* **String & Secret Intelligence:** Detects cleartext endpoints, hardcoded API keys/tokens, database connection strings, SQL queries, and PII with automatic secret redaction in report artifacts.
* **.NET & AI-Browser / Chromium Audits:** Inventories P/Invoke declarations and sensitive APIs in `.NET` assemblies, and audits embedded Chromium/AI-browser profiles for plaintext credentials, insecure cookie flags, dangerous launch switches, over-privileged extensions, and unencrypted MCP/LLM API keys.

### Phase 1: Static Binary Hardening, Supply-Chain & Host ACLs
* **Exploit Mitigations (`TCP-BIN-001`):** Audits PE/ELF/Mach-O headers for `ASLR`, 64-bit `High-Entropy ASLR`, `DEP/NX`, `Control Flow Guard (CFG)`, `Intel CET Shadow Stack`, `SafeSEH`, and `FORCE_INTEGRITY`.
* **Native Crypto & Anti-Tamper (`TCP-BIN-003`):** Flags embedded AES Rijndael S-boxes, non-cryptographic PRNG imports (`rand`/`srand`/`RtlRandom`), and extracts hardcoded TLS `sha256/...` SPKI pins and PEM trust anchors.
* **Air-Gapped SCA & KEV/EPSS Matching (`TCP-SCA-001`):** Fingerprints bundled C/C++ DLLs (`OpenSSL`, `libcurl`, `SQLite3`, `zlib`, `CEF`, `Qt`) and matches package manifests against an offline **OSV.dev + CISA KEV + FIRST EPSS** database (`config/offline_vulns.json`).
* **Filesystem & Host Posture (`TCP-HOST-001`):** Evaluates `icacls`/SDDL permissions on installation and auto-update directories, custom Trusted Root CAs, inbound Windows Firewall rules, and Windows Credential Manager targets.

### Phase 2: Network Transport & Wire-Protocol Analysis
* **PCAP/PCAPNG & Non-HTTP Dissectors (`TCP-NET-001`):** Extracts TLS SNI hostnames, flags legacy TLS handshakes, and decodes cleartext credentials/frames across HTTP, **MSSQL TDS**, **PostgreSQL**, **MQTT**, and **cleartext HTTP/2 / gRPC**.
* **Active TLS & MITM Proxy Capture:** Optional scope-allowlisted TLS version/cipher probing and local `mitmdump` / HTTP CONNECT capture (`scripts/proxy_mitm_capture.ps1`).

### Phase 3: Managed Frameworks, Decompilation & Offline IPC
* **Electron & ASAR Auditing (`TCP-ELEC-001`):** Inspects Electron Fuses and `app.asar` `webPreferences` (`nodeIntegration`, `contextIsolation`, `sandbox`, `webSecurity`).
* **DLL Search-Order Hijacking (`TCP-HOST-002`):** Correlates static PE Import Address Tables (IAT) and Procmon CSV traces to detect phantom or user-writable DLL loads.
* **Headless Decompilation & Code Rules:** Runs `ilspycmd` (`.NET`) or `jadx` (Java) with Semgrep/built-in rules to detect insecure TLS callbacks, SQL concatenation, and unsafe deserialization.
* **Runtime State-Diff & IPC (`TCP-IPC-001`):** Audits offline Named Pipes, COM/DCOM registrations, SYSTEM scheduled tasks, custom URI handlers, and pre/post execution filesystem & `Run` registry diffs (`--state-diff`).

### Phase 4: Authorization-Gated Runtime Memory Hygiene
* **Post-Logout Memory & Frida API Hooks (`TCP-MEM-001`):** Scans post-logout `.dmp` memory dumps for retained session tokens/canaries and evaluates Frida runtime API trace logs (`--runtime-hooks`) for unencrypted DPAPI calls, cleartext WinHTTP requests, and user-writable DLL loads.

---

## Installation

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install TIRtcp and dependencies
pip install --upgrade pip
pip install -r requirements.txt
pip install -e .

Quick Start & CLI Usage
1. Offline / Static Assessment
python -m analyzer.tirtcp `
  --target "C:\Users\ADMIN\Downloads\vpro_secret\ModernPaint.exe" `
  --compliance general `
  --engagement-id ENG-2026-001 `
  --no-active-probe `
  --output .\reports
C:\Users\ADMIN\Downloads\vpro_secret\ModernPaint.exe
  2. Full 4-Phase Assessment (with Host Evidence, PCAP, State Diff & PDF Export)
  python -m analyzer.tirtcp `
  --target "C:\Users\ADMIN\Downloads\vpro_secret\ModernPaint.exe" `
  --evidence .\evidence\host_evidence.json `
  --pcap .\evidence\capture.pcapng `
  --procmon-csv .\evidence\procmon.csv `
  --state-diff .\evidence\state_diff.json `
  --runtime-hooks .\evidence\runtime_hooks.json `
  --memory-dump .\evidence\post_logout.dmp `
  --canary-markers "SessionSecret#2026" `
  --compliance bfsi `
  --authorized `
  --engagement-id ENG-2026-BFSI `
  --baseline-report .\reports\previous_run.json `
  --pdf `
  --output .\reports

  3. One-Command Windows Assessment Wrapper

  .\scripts\assess_target.ps1 `
  -Target "C:\Program Files\TargetApp\Client.exe" `
  -Compliance bfsi `
  -DynamicCapture `
  -FridaHook `
  -Authorized `
  -EngagementId ENG-2026-002

Compliance Frameworks Supported

General Profile (--compliance general): ISO/IEC 27001, OWASP Desktop/MASVS-aligned technical controls, and India DPDP Act / Rules 2025.

BFSI Profile (--compliance bfsi): All General controls plus RBI Digital Payment Security Controls and PCI DSS v4.0.
MDEOF

echo "[3/3] Verifying requirements.txt & running pytest regression suite..."
"$PYTHON_BIN" -m pytest -v tests/
echo "[+] requirements.txt, pyproject.toml, and README.md updated and verified!"

### Execute & Commit Documentation Update

```powershell
& "C:\Program Files\Git\bin\bash.exe" update_docs_and_reqs.sh
Remove-Item -Force .\update_docs_and_reqs.sh -ErrorAction SilentlyContinue
git add requirements.txt pyproject.toml README.md
git commit -m "Update requirements.txt, pyproject.toml, and README.md for TIRtcp v1.0.0"
git push origin main
### 4. Client-Only Engagement & Lab Verification Harnesses (v2.2.0)
* **Generate Client Intake Checklist & Build SHA-256:**
  `python scripts/intake_checklist.py --client "ClientName" --app "TargetApp" --binary "C:\Path\To\Setup.exe"`
* **Run Local Update-Channel Tamper Harness (Tampered Manifest / Unsigned / Downgrade / Hash Mismatch):**
  `python scripts/update_channel_harness.py --port 18080 --duration 30`
* **Run Benign Marker-DLL Sideloading Proof:**
  `python scripts/dll_canary_proof.py --exe "C:\Path\To\Target.exe" --dll-name "version.dll" --dir "C:\Path\To\AppDir"`
* **Export Client-Ready Report (Confirmed Findings Only + 6-Surface Coverage Gate):**
  `python -m analyzer.tirtcp --target "C:\Path\To\Target" --authorized --live-host --confirmed-only --min-coverage 80 --signoff-gaps --sbom --pdf`
* **Replay & Diff Patched Build Against Baseline:**
  `python scripts/retest_replay.py --baseline reports\baseline.json --retest reports\retest.json`

### 5. Automated Frida Runtime Hooks & Active Surface Verification (v2.3.0)
* **Generate/Run Frida Crypto, TLS Pinning, DPAPI & Named Pipe Runtime Hooks:**
  `python scripts/frida_runtime_hooks.py --target "C:\Path\To\Target.exe" --duration 15`
* **Actively Verify Discovered Endpoints & Two-Account IDOR in Inventory:**
  `python scripts/surface_active_verifier.py --report reports\tirtcp_target.json --base-url "http://127.0.0.1:8080" --token-user-a "<TOKEN_A>" --token-user-b "<TOKEN_B>"`

### 6. Single-Command Client Engagement Orchestrator & Host State Diff (v2.4.0)
* **Run Complete Client Engagement Pipeline (Intake + Snapshot + Scan + Active Verifier + Test Plan + Report QA):**
  `python scripts/client_engagement_runner.py --client "ClientCorp" --app "TargetApp" --target "C:\Path\To\Target" --base-url "http://127.0.0.1:8080"`
* **Capture & Diff Before/After Host Storage, Registry & Named Pipe Residue:**
  `python scripts/host_state_snapshot.py snap --dir "C:\Users\Public\AppData\Local\Target" --keyword Target --out before.json`
  `python scripts/host_state_snapshot.py diff --before before.json --after after.json --out diff.json`

### 7. Application Hardening & Bypass-Resilience Probes (v2.5.0)
* **Business-Logic & Client-Side Validation Bypass Probe:**
  `python scripts/hardening_tamper_probe.py --base-url "http://127.0.0.1:8080" --endpoint "/api/wallet/topup" --token "<TOKEN>"`
* **Input Boundary, Path Traversal & Parser Hardening Probe:**
  `python scripts/input_boundary_probe.py --exe "C:\Path\To\Target.exe" --out reports\input_boundary_results.json`
* **Session Replay, Device-Binding & Privilege-Escalation Probe:**
  `python scripts/session_hardening_probe.py --base-url "http://127.0.0.1:8080" --token-user-a "<USER_A_TOKEN>" --admin-path "/api/admin/refund" --user-b-path "/api/orders/2"`

### 8. Named Pipe IPC Probe & Consolidated Hardening Matrix (v2.6.0)
* **Probe Windows Named Pipe IPC Channels for Unauthenticated Access:**
  `python scripts/ipc_pipe_tamper_probe.py --pipe "ModernPaint_IPC_v1" --out reports\ipc_pipe_tamper_results.json`
* **Aggregate All Hardening & Bypass Results into a Client-Deliverable HTML/JSON Matrix:**
  `python scripts/hardening_matrix_aggregator.py --reports-dir reports --out-prefix reports\hardening_resilience_matrix`




## Complete Client-Engagement Hardening & Verification Workflow (v2.6.0)
Once pushed, your full NDA client-engagement workflow runs cleanly in four steps:

1. Baseline & Static + Live-Host Inventory Scan:

PowerShell
python scripts/client_engagement_runner.py --client "ClientCorp" --app "TargetApp" --target "C:\Path\To\Target" --base-url "http://127.0.0.1:8080" --output reports\client_run

2. Execute Active Hardening & Bypass Probes Against Discovered Surfaces:

PowerShell
python scripts/hardening_tamper_probe.py --base-url "http://127.0.0.1:8080" --endpoint "/api/license/activate" --token "<TOKEN>" --out reports\client_run\hardening_tamper_results.json
python scripts/input_boundary_probe.py --exe "C:\Path\To\Target.exe" --out reports\client_run\input_boundary_results.json
python scripts/session_hardening_probe.py --base-url "http://127.0.0.1:8080" --token-user-a "<USER_A_TOKEN>" --admin-path "/api/admin" --user-b-path "/api/orders/2" --out reports\client_run\session_hardening_results.json
python scripts/ipc_pipe_tamper_probe.py --pipe "Target_IPC_Pipe" --out reports\client_run\ipc_pipe_tamper_results.json
python scripts/dll_canary_proof.py --exe "C:\Path\To\Target.exe" --dll-name "version.dll" --dir "C:\Path\To\TargetDir" --out reports\client_run\tirtcp_dll_canary_proof.json

3. Generate the Client-Deliverable Hardening & Bypass Resilience Matrix (HTML + JSON):

PowerShell
python scripts/hardening_matrix_aggregator.py --reports-dir reports\client_run --out-prefix reports\client_run\hardening_resilience_matrix


4. Verify Zero Secret Leaks & Completeness Before Delivery:

PowerShell
python scripts/report_qa.py reports\client_run\tirtcp_Target.json
### 9. Multi-Scenario Behavioral Evaluation Suite (v2.9.0)
* **Evaluate TIRtcp Across Vulnerable POS/Finance, AI/MCP Agent, and Hardened Baseline Scenarios:**
  `python scripts/scenario_evaluator.py --out reports\scenario_eval`

# 1. Full static + dynamic local HTTP/auth/token/body scan (auto-discovers port)
python -m analyzer.tirtcp `
    --target "C:\Users\ADMIN\Downloads\vpro_secret\ModernPaint.exe" `
    --compliance bfsi `
    --engagement-id ENG-MP-TB2-HARDENED `
    --authorized `
    --local-probe-url auto `
    --active-auth-probe `
    --check-oversized-login `
    --sbom `
    --output reports\modernpaint_hardened

# 2. Automated live browser localStorage + Burp-style login token-swap audit (TB2-14 & TB2-15)
python scripts\browser_session_audit.py `
    --url auto `
    --process-name ModernPaint `
    --user-a "attacker" --pass-a "1234" `
    --user-b "hacker" --pass-b "1234" `
    --out reports\modernpaint_browser_audit