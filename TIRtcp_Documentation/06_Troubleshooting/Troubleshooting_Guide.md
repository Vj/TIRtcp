# TIRtcp v1.0.0 — Troubleshooting & Error Resolution Guide

This guide documents real operational errors encountered during Windows setup, assessment execution, database operations, sealing, and reporting, along with exact diagnostics and verified fixes.

---

### Error 01 — `python` or `pip` is not recognized as an internal or external command
1. **Error Message:** `python : The term 'python' is not recognized as the name of a cmdlet...`
2. **Possible Reason:** Python 3.10+ is not installed or "Add Python to PATH" was unchecked during setup; OR you have the portable `dist\TIRtcp_win64\tirtcp.exe` bundle which does not require Python.
3. **Identify Cause:** Run `where.exe python` or `Get-Command py -ErrorAction SilentlyContinue`.
4. **Resolution:** Either use `.\dist\TIRtcp_win64\tirtcp.exe` directly, or install Python 3.11+ (64-bit) checking **Add python.exe to PATH**, then restart PowerShell.
5. **Corrected Command:** `.\dist\TIRtcp_win64\tirtcp.exe --help`
6. **Verify Resolved:** Prints 290 lines of CLI help options with exit code `0`.

### Error 02 — Virtual Environment Activation Blocked (`PSSecurityException`)
1. **Error Message:** `Activate.ps1 cannot be loaded because running scripts is disabled on this system.`
2. **Possible Reason:** Windows PowerShell default `Restricted` execution policy blocks `.ps1` scripts.
3. **Identify Cause:** Run `Get-ExecutionPolicy`.
4. **Resolution:** Set process-scoped bypass for the current window (does not weaken machine-wide security):
5. **Corrected Command:** `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass; .\.venv\Scripts\Activate.ps1`
6. **Verify Resolved:** Prompt prefix changes to `(.venv)`.

### Error 03 — Missing Dependencies / Editable Install Version Mismatch
1. **Error Message:** `ModuleNotFoundError: No module named 'pefile'` or `ImportError: cannot import name '__version__' from 'analyzer'`
2. **Possible Reason:** Commands were run from system Python instead of `.venv`, or an older editable installation was not refreshed for `v1.0.0`.
3. **Identify Cause:** Run `.\.venv\Scripts\python.exe -m pip check` and `pip show tirtcp`.
4. **Resolution:** Activate `.venv`, reinstall `requirements.txt`, and refresh local metadata.
5. **Corrected Command:** `.\.venv\Scripts\python.exe -m pip install -r requirements.txt; .\.venv\Scripts\python.exe -m pip install --no-deps -e .`
6. **Verify Resolved:** `pip show tirtcp` displays `Version: 1.0.0` and `pip check` prints `No broken requirements found.`

### Error 04 — `[!] Input Error: Target path does not exist`
1. **Error Message:** `[!] Input Error: Target path does not exist: ...\file.exe` (`[ExitCode: 1]`)
2. **Possible Reason:** Typo in `--target` path, missing quotes around paths containing spaces, or relative path run from wrong working directory.
3. **Identify Cause:** Run `Test-Path "<your-path>"` in PowerShell.
4. **Resolution:** Quote all paths with spaces and verify location with `Get-Location`.
5. **Corrected Command:** `.\dist\TIRtcp_win64\tirtcp.exe --target "C:\Program Files\MyApp\Client.exe"`
6. **Verify Resolved:** Scanner initializes Phase 0 with `Target Inventory : 1+ file(s) indexed`.

### Error 05 — `SEAL_MANIFEST.json not found` During `--verify-seal`
1. **Error Message:** `{"error": "SEAL_MANIFEST.json not found in ...\infra_run"}` (`[ExitCode: 2]`)
2. **Possible Reason:** `--verify-seal` was pointed at `--output` root (`infra_run`) instead of the generated `tirnet_tirad` subfolder, OR `--seal-evidence` was forgotten during the scan.
3. **Identify Cause:** Check `Get-ChildItem -Recurse -Filter SEAL_MANIFEST.json .\infra_run`.
4. **Resolution:** Point `--verify-seal` directly to the directory containing `SEAL_MANIFEST.json` (`<output>\tirnet_tirad`).
5. **Corrected Command:** `.\dist\TIRtcp_win64\tirtcp.exe --verify-seal .\reports\infra_run\tirnet_tirad`
6. **Verify Resolved:** Output displays `"verified": true, "manifest_hash_ok": true` (`ExitCode: 0`).

### Error 06 — `UnicodeDecodeError` or Garbled Dashes in Redirected Windows Console Output
1. **Error Message:** `UnicodeDecodeError: 'utf-8' codec can't decode byte 0x96` or `?` boxes in logs.
2. **Possible Reason:** Windows PowerShell defaults child pipes to legacy `cp1252` rather than UTF-8.
3. **Identify Cause:** Check `[Console]::OutputEncoding`.
4. **Resolution:** Export `$env:PYTHONIOENCODING = "utf-8"` before running TIRtcp.
5. **Corrected Command:** `$env:PYTHONIOENCODING = "utf-8"; .\dist\TIRtcp_win64\tirtcp.exe --help`
6. **Verify Resolved:** Clean UTF-8 typography across help text and JSON outputs.

### Error 07 — Policy Gate Failure (`[!] Policy gate 'strict_production' failed -> exit 2`)
1. **Error Message:** `[!] Policy gate 'strict_production' failed -> exit 2`
2. **Possible Reason:** This is an **intentional fail-closed security control (`M19`/`M47`)**: findings in the run breached `strict_production` Critical/High thresholds defined in `config\tirnet_policy_gate.yaml`. Reports WERE still written before exiting with `2`.
3. **Identify Cause:** Inspect generated `tirnet_tirad_executive.html` to view blocking Critical/High findings.
4. **Resolution:** Remediate blocking findings (or for baseline discovery labs, use `--policy-gate baseline_audit` during initial baselining).
5. **Corrected Command:** `.\dist\TIRtcp_win64\tirtcp.exe --target .\scope.txt --tirnet-snapshot-json .\net.json --policy-gate baseline_audit`
6. **Verify Resolved:** Gate evaluates cleanly once policy limits are met.

### Error 08 — Permission Denied Reading Live Host Registry/ACL (`WinError 5` / Access Denied)
1. **Error Message:** `Access is denied` or incomplete ACL checks during `--live-host`.
2. **Possible Reason:** Analyzing `Program Files` or system services without elevated Administrator privileges, OR running without `--live-host` on a copied folder.
3. **Identify Cause:** Check `[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole("Administrator")`.
4. **Resolution:** Run an elevated Administrator PowerShell session on the assessment VM, OR run `tirtcp-collector.exe` with local admin on the target host and pass `--evidence host_evidence.json` offline.
5. **Verify Resolved:** `TCP-HOST-001` evaluates DACLs without Access Denied gaps.

### Error 09 — SQLite `database is locked` or Corrupted Recovery Target
1. **Error Message:** `sqlite3.OperationalError: database is locked` or `--restore-db` hash verification error.
2. **Possible Reason:** Another Web UI (`--serve-ui`) instance holds a write lock on pre-WAL SQLite file, or backup file was altered/mismatched with `.manifest.json`.
3. **Identify Cause:** Check active `tirtcp.exe` processes (`Get-Process tirtcp*`) and verify `.manifest.json` integrity.
4. **Resolution:** TIRtcp `1.0.0` enables `WAL` + `busy_timeout=5000`; stop conflicting `--serve-ui` servers before restoring, then run `--restore-db` using the intact `.db` + `.manifest.json` pair.
5. **Corrected Command:** `.\dist\TIRtcp_win64\tirtcp.exe --restore-db .\backups\sample_tir_history_backup_*.db --history-db .\data\tir_history.db`
6. **Verify Resolved:** Output returns `"restored": true` cleanly.

### Error 10 — Web Workbench Port Conflict (`OSError: [WinError 10048] Address already in use`)
1. **Error Message:** Socket bind error on `127.0.0.1:8765`.
2. **Possible Reason:** Another local Web Workbench session or background service is already listening on TCP port `8765`.
3. **Identify Cause:** Run `Get-NetTCPConnection -LocalPort 8765 -ErrorAction SilentlyContinue`.
4. **Resolution:** Specify an alternate loopback port with `--ui-port`.
5. **Corrected Command:** `... --serve-ui --ui-port 8790 --ui-token "$env:TIRTCP_UI_TOKEN"`
6. **Verify Resolved:** Console logs `Serving TIRtcp Web Workbench at http://127.0.0.1:8790`.

### Error 11 — API HTTP `401 Unauthorized` / `403 Forbidden` on `/api/v1/*`
1. **Error Message:** HTTP `401 Unauthorized` or `403 Forbidden` querying `/api/v1/runs`.
2. **Possible Reason:** Missing `Authorization: Bearer <token>` header, wrong `--ui-token`, or RBAC token role (`auditor`) attempted a write (`POST`) operation (`M35`/`M42`).
3. **Identify Cause:** Check request headers and principal role permissions (`admin`/`assessor`/`reviewer`/`auditor`).
4. **Corrected Command (PowerShell):** `Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/v1/runs" -Headers @{Authorization="Bearer $env:TIRTCP_UI_TOKEN"}`
5. **Verify Resolved:** HTTP `200 OK` JSON response returned.

### Error 12 — PowerShell vs. Bash Syntax Confusion (`&&`, `export`, `/` paths)
1. **Error Message:** `The term 'export' is not recognized` or `Cannot process argument transformation...`
2. **Possible Reason:** Linux `.sh` examples (`export VAR=x`, `source .venv/bin/activate`) were pasted into Windows PowerShell.
3. **Resolution:** Always match terminal type using `02_Installation_Guide\Installation_Guide.md` (use `$env:VAR="x"` and `;` in PowerShell).

### Error 13 — PDF Export Skipped or WeasyPrint Pango Warning
1. **Error Message:** `[!] PDF export requires WeasyPrint` or `GLib-GIO-WARNING` on UWP apps.
2. **Possible Reason:** In `.venv` source mode without GTK3 runtime DLLs, WeasyPrint cannot render PDF (benign `GLib-GIO-WARNING` lines from Windows registry can be safely ignored if PDF succeeds). Using standalone `dist\TIRtcp_win64\tirtcp.exe` bundles all GTK3 DLLs cleanly!
3. **Resolution:** Run `--pdf` via `dist\TIRtcp_win64\tirtcp.exe`, or omit `--pdf` and print generated `.html` report directly from Microsoft Edge (`Ctrl+P` -> Save as PDF).

### Error 14 — Offline Connectivity / Ollama Unreachable Warning
1. **Error Message:** HTTP connection refused to `127.0.0.1:11434` or NVD API timeout when offline.
2. **Possible Reason:** `--ai-triage` enabled without local Ollama daemon running, or live update attempted in an air-gapped enclave.
3. **Resolution:** TIRtcp automatically falls back to deterministic offline executive triage (`M14`); pass `--tirnet-profile airgapped_offline --no-active-probe` and `--threat-intel-json config\threat_intel_sample.json` for zero-network runs.
