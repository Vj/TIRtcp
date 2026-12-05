# TIRtcp v1.0.0 — Analyst Knowledge Assessment & Certification Quiz

**Passing Threshold:** `85%` (`13` out of `15` questions) + Completed `Competency_Checklist.xlsx`  
**Target Audience:** Security Assessment Team Members & New Analysts  

---

## Questions

1. **Authorization Gate:** What happens if an analyst runs `tirtcp.exe --target app.exe --memory-dump dump.dmp` WITHOUT passing `--authorized`?  
   - A) TIRtcp automatically skips runtime checks unless `--authorized` is explicitly provided.  
   - B) TIRtcp runs memory dumps anyway in degraded mode.  
   - C) TIRtcp uploads the memory dump to VirusTotal.

2. **Default TIRnet Mode:** What is the default assessment behavior of TIRnet/TIRad when `--assessment-mode` is omitted?  
   - A) Active exploitation & password spraying  
   - B) `--assessment-mode unauth` (read-only non-invasive posture checks)  
   - C) Full credential coercion

3. **Air-Gapped Offline Workflow:** Which script safely collects read-only Active Directory and host posture JSON bundles inside a controlled Windows domain without installing TIRtcp on Domain Controllers?  
   - A) `scripts\build_release.ps1`  
   - B) `scripts\collect_ad_offline.ps1`  
   - C) `scripts\package_offline_update.py`

4. **Windows Terminal Encoding:** Before executing `tirtcp.exe` or PowerShell capture pipelines on Windows, why should `$env:PYTHONIOENCODING = "utf-8"` be set?  
   - A) To disable SSL verification  
   - B) To ensure Unicode typography and findings export cleanly instead of failing with `cp1252` codec errors when redirected  
   - C) To allocate extra memory to SQLite

5. **Evidence Tamper Protection (`M20`/`M48`):** What does `--seal-evidence` generate, and how does an analyst verify it later?  
   - A) Generates `SEAL_MANIFEST.json` (`SHA-256` + optional `HMAC-SHA256`); verify via `--verify-seal <output_dir>`  
   - B) Compresses files with ZIP password `1234`  
   - C) Deletes all raw logs after creating a PDF

6. **Validation Classification (`M21`):** Which validation status indicates that a vulnerability was corroborated by independent detection methods without conflicting or stale evidence?  
   - A) `potential`  
   - B) `confirmed`  
   - C) `suppressed`

7. **False Positive Governance (`M23`):** Under `--strict-suppression`, what happens if an existing false-positive suppression reaches its expiration date or lacks an assessor identity/justification?  
   - A) It stays permanently hidden forever  
   - B) It is rejected/expired and the finding automatically reopens if detected again  
   - C) It downgrades Severity from Critical to Informational

8. **7-Factor Risk Scoring (`M24`):** Can passing `--compensating-controls mfa_enforced,network_segmentation` completely reduce a Critical finding's risk score to zero (`0.0`)?  
   - A) Yes, compensating controls zero out all risk  
   - B) No, compensating controls apply bounded risk mitigation while preserving exploitability and asset criticality awareness  
   - C) Only on Linux targets

9. **Positive Remediation Closure (`M25`):** In `remediation_verification.json`, what distinguishes `VERIFIED_CLOSED` from `UNVERIFIED_ABSENCE`?  
   - A) `VERIFIED_CLOSED` means re-testing affirmatively probed the target control and confirmed secure state, rather than merely failing to reach the host  
   - B) They mean identical things  
   - C) `UNVERIFIED_ABSENCE` triggers Jira deletion

10. **Web Workbench Security (`M17`/`M42`/`M50`):** Why does `--serve-ui` bind strictly to `127.0.0.1` (loopback) and why should `--ui-token` always be configured?  
    - A) To prevent accidental network exposure of raw assessment findings and enforce Bearer authentication + RBAC scoping across `/api/v1/*`  
    - B) To make the browser render SVG faster  
    - C) Because HTTP does not work on LAN interfaces

11. **Policy-as-Code Gate (`M19`/`M47`):** When `--policy-gate strict_production` fails during an assessment or CI/CD pipeline, what exit code behavior should the analyst expect?  
    - A) Exit code `0` with a hidden warning  
    - B) Fail-closed non-zero exit code blocking release sign-off until critical/high threshold violations are remediated  
    - C) Automatic deletion of `tirnet_tirad_report.json`

12. **SQLite Backup & Restoration (`M43`/`M45`):** What validations occur before `--restore-db` overwrites the target `--history-db` file?  
    - A) No checks; plain file overwrite  
    - B) Verification of SHA-256 checksum, optional HMAC signature, and SQLite integrity before creating a pre-restore safety snapshot  
    - C) Full re-scan of the Active Directory domain

13. **Compliance Scope:** Which `--compliance` option adds PCI DSS v4.0 and RBI Digital Payment Security Controls on top of general CWE/ASVS/MASVS/DPDP checks?  
    - A) `--compliance general`  
    - B) `--compliance bfsi`  
    - C) `--compliance pci-only`

14. **Report Interpretation (`--confirmed-only` vs default):** Why might a client-facing executive deliverable use `--confirmed-only --min-coverage 80 --signoff-gaps`?  
    - A) To filter unverified heuristic observations out of the final PDF while enforcing documented coverage accountability across all 6 attack surfaces  
    - B) To increase the finding count artificially  
    - C) To disable SHA-256 evidence hashing

15. **Prompt-Injection Defense (`M49`):** When using offline local Ollama triage (`--ai-triage`), how does TIRtcp protect against maliciously crafted banners or AD attributes containing prompt-injection strings?  
    - A) It disables local execution  
    - B) Pre-prompt PII/secret scrubbing plus automated prompt-injection detection & neutralization (`ollama_triage.py`), falling back deterministically offline if Ollama is unreachable  
    - C) It forwards the banner to a public cloud API

---

## Answer Key (For Team Leads / Assessors)

`1: A` | `2: B` | `3: B` | `4: B` | `5: A` | `6: B` | `7: B` | `8: B` | `9: A` | `10: A` | `11: B` | `12: B` | `13: B` | `14: A` | `15: B`
