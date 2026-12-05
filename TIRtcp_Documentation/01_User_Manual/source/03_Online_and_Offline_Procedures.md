# Chapter 3 — Online and Offline Operational Procedures

TIRtcp is engineered **offline-first** for restricted, air-gapped, and regulated (BFSI) assessment environments, while supporting optional allowlisted active and local API integrations when network connectivity is authorized.

---

## 1. Feature Classification Matrix (Online vs. Offline Availability)

| Feature Category | Availability Mode | Connectivity Needed | Behavior / Notes When Offline |
|---|---|---|---|
| **Static PE / .NET / Electron ASAR / Qt / Secret Scanning** | **Fully Offline** | None | Runs 100% locally with full accuracy. |
| **Offline Authenticode (`asn1crypto`) & SCA (`offline_vulns.json`)** | **Fully Offline** | None | Verifies digests/chains and matches packages against local OSV/KEV/EPSS catalog (`config\offline_vulns.json`). |
| **PCAP Wire Dissection & Procmon CSV DLL Hijack Audit** | **Fully Offline** | None | Inspects captured `.pcap`/`.pcapng` and `.csv` traces locally. |
| **Offline Host (`--evidence`), AD (`--tirad-offline-bundle`), Entra (`--entra-snapshot-json`), Seg (`--segmentation-json`), M29–M33 Snapshots** | **Fully Offline** | None | Collect inside environment using `tirtcp-collector.exe` or `scripts\collect_ad_offline.ps1`; analyze on air-gapped workstation. |
| **M21–M25 Validation, Evidence ZIP, FP Governance, 7-Factor Risk, Remediation Verification** | **Fully Offline** | None | Runs 100% locally against findings and `--history-db`. |
| **SQLite WAL History DB (`--history-db`), Backup/Restore (`--backup-db` / `--restore-db`), Workspace Sealing** | **Fully Offline** | None | Uses embedded SQLite (`0` external DB servers needed). |
| **HTML, PDF (WeasyPrint), JSON, SARIF, CSV, CycloneDX SBOM, SIEM File Exports (CEF/LEEF/OCSF), Jira/ServiceNow/GitHub JSON** | **Fully Offline** | None | Writes self-contained artifacts directly to `--output`. |
| **Local Web Workbench & `/api/v1/*` REST API (`--serve-ui`)** | **Fully Offline (Loopback)** | Loopback `127.0.0.1` only | Strictly bound to `127.0.0.1`; requires no internet access. |
| **Local Ollama AI Triage (`--ai-triage`)** | **Both (Local AI / Offline Deterministic Fallback)** | Optional `http://127.0.0.1:11434` | If Ollama is running on loopback, synthesizes AI narrative with PII/prompt-injection guards; otherwise falls back cleanly to deterministic offline summary. |
| **Live TIRnet / TIRad Probes (`--tirnet-subnet`, `--tirad-dc`), Active TLS / Local HTTP (`--endpoints`, `--local-url`), Browser Audit** | **Both / Reduced Offline** | Internal LAN / Target Scope | Requires internal network reachability & `--tirnet-allowlist` / `--scope-file`; skipped automatically with `--no-active-probe` or offline snapshots. |
| **Online Webhook Dispatch (`--webhook-url`), Live NVD/OSV Vulnerability DB Sync (`scripts\update_vuln_db.py`)** | **Online Required (for live push/download)** | Internal SIEM HTTPS or Internet | Without internet, use signed offline update packages (`scripts\package_offline_update.py`) and offline file exports. |

---

## 2. Standard Offline (Air-Gapped) Workflow

1. **Step 1 — Collect on Target Host / AD Domain (Read-Only):**
   - For Windows thick-client host state: run `tirtcp-collector.exe --output .\host_evidence.json`
   - For Windows AD & Server infrastructure: run `.\scripts\collect_ad_offline.ps1 -OutDir .\ad_offline`
2. **Step 2 — Transfer Safely via Approved Media:** Copy `host_evidence.json` and `ad_offline\*.json` to the offline analysis workstation.
3. **Step 3 — Execute Analysis Offline:** Always include `--no-active-probe` (for thick clients) or `--tirnet-profile airgapped_offline` (for infrastructure) so zero unintended outbound packets are sent.
4. **Step 4 — Seal Deliverables:** Pass `--seal-evidence` so `SEAL_MANIFEST.json` locks every JSON, HTML, PDF, and Evidence ZIP before delivery.

---

## 3. Standard Online / Live Lab Assessment Workflow

1. Obtain formal written scope approval defining allowed CIDRs, hostnames, and maintenance windows.
2. Save authorized IP/CIDR/hostname rules to `scope.txt` and pass `--scope-file scope.txt` and `--tirnet-allowlist <CIDR>`.
3. Default to `--assessment-mode unauth` (read-only protocol negotiation). Do not pass `--authorized` unless Phase 4 runtime/memory checks were explicitly approved in the Rules of Engagement.
4. Monitor webhook rate limits or internal SIEM endpoints (`--webhook-min-severity high`); if an external integration is unreachable during a scan, TIRtcp logs the warning without losing generated JSON/HTML/PDF reports.
