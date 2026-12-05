# Chapter 5 — Security, Authorization & Operational Guidelines

Running a security scanner carelessly on production hosts can create operational disruptions or violate legal/policy boundaries. Follow these mandatory rules for every engagement.

---

## 1. Mandatory Pre-Assessment Authorization & Scope Rules

1. **Written Authorization Required:** Never run active network probes, local HTTP active auth tests, or runtime memory checks without documented Rules of Engagement (RoE) sign-off.
2. **Enforce Allowlists Everywhere:**
   - Thick-client TLS/HTTP probes: Pass `--scope-file scope.txt` containing only approved hostnames, wildcards, or CIDRs.
   - TIRnet internal sweeps: Always pair `--tirnet-subnet` with explicit `--tirnet-allowlist` CIDRs so out-of-scope corporate subnets are blocked by guardrail logic.
3. **Know Intrusive vs. Safe Modes:**
   - **Safe / Non-Invasive (Default):** `--assessment-mode unauth`, `--no-active-probe`, `--tirnet-profile airgapped_offline`, `--tirad-offline-bundle`.
   - **Authorization-Gated (`--authorized`):** Phase 4 post-logout memory dump scanning (`--memory-dump`), Frida API hooking (`--runtime-hooks`), target process launching (`--launch-target`), and `--active-auth-probe`. Never enable `--authorized` on a live production financial server unless explicitly approved in a sandbox/test window.

---

## 2. Handling Credentials, API Keys & Sensitive Evidence

1. **Never Put Passwords or API Keys Directly in Shared Scripts:** Store secrets in environment variables (`$env:TIRTCP_SEAL_KEY`, `$env:TIRTCP_UI_TOKEN`) or Windows DPAPI Vault (`credential_vault.py`).
2. **Verify Secret Redaction Before External Sharing:** TIRtcp automatically redacts detected secrets in HTML/JSON reports, Ollama prompts (`M49`), and webhook payloads (`M16`), but analysts must spot-check copied PCAP/memory screenshots before emailing client teams.
3. **Always Protect the Local Web Workbench (`M17`/`M42`/`M50`):**
   - Always start `--serve-ui` with a strong `--ui-token` (`>= 24` random characters).
   - Never expose the loopback workbench port (`127.0.0.1:8765`) externally via `netsh` portproxy or SSH tunnel without TLS + access control.

---

## 3. Evidence Retention, Integrity Sealing & Log Hygiene

1. **Seal Every Final Client Folder (`--seal-evidence`):** Always run `--seal-evidence` (with `--seal-key "$env:TIRTCP_SEAL_KEY"` in HMAC environments) and verify `<output>\tirnet_tirad` using `--verify-seal` before archiving.
2. **Retain SHA-256 Backups (`--backup-db`):** Back up `tir_history.db` daily during multi-week engagements and verify backups can restore cleanly.
3. **Clean Up Temporary Target Artifacts After Testing:** Remove QA canary markers (`--canary-markers`), test memory dumps (`.dmp`), and Frida traces from target QA workstations using secure deletion once evidence ZIPs (`--export-evidence-zip`) are verified.
