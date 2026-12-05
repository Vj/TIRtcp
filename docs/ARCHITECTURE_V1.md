# TIRtcp v1.0.0 — Consolidated Technical Architecture

**Product:** TIRtcp — Cybersecurity Assessment Platform  
**Version:** `1.0.0` (Internal Engine Lineage: `4.5.0`)  
**Authoritative Version Constant:** `analyzer/__init__.py` (`__version__ = "1.0.0"`)  

---

## 1. Platform Overview

TIRtcp is an offline-first cybersecurity assessment, compliance auditing, and enterprise governance platform unified behind a single CLI entrypoint (`python -m analyzer.tirtcp` / `tirtcp.exe`). It combines two tightly integrated assessment planes:

1. **Thick-Client Security & Compliance Pipeline (Phases 0–4):** Static PE/.NET/Electron/Qt/Android companion binary analysis, offline Windows host ACL/firewall/registry/pipe posture, PCAP/wire-protocol inspection, decompiled SAST rules, and authorization-gated runtime/memory analysis.
2. **TIRnet (Internal Network Infrastructure) & TIRad (Active Directory & Entra Hybrid Identity) Pipeline (`M1–M50`):** Read-only network/service/DNS/DB/endpoint audits, LDAP/Kerberos/ADCS/SYSVOL/Entra/Identity-Lifecycle audits, multi-hop Tier-0 attack-path synthesis, finding validation (`M21`), content-addressed SHA-256 evidence intelligence (`M22`), false-positive governance (`M23`), 7-factor risk scoring (`M24`), remediation verification (`M25`), multi-client RBAC & workflows (`M34–M39`), SIEM/Ticketing/REST API v1 (`M40–M42`), and product security/backup/recovery (`M43–M50`).

```mermaid
flowchart TD
    CLI["CLI Orchestrator (analyzer/tirtcp.py)"] --> GATE["Scope, Authorization & Compliance Gate (core/auth_gate.py, core/scope.py)"]
    CLI -->|"--backup-db / --restore-db / --verify-seal / --self-security-check / --platform-sbom"| MAINT["Standalone Maintenance & Product Security Mode"]
    GATE --> P04["Thick-Client Phases 0–4"]
    GATE --> TIRNT["TIRnet & TIRad Engine (M1–M50)"]

    subgraph P04_MODS ["Thick-Client Pipeline (Phases 0–4)"]
        P0["Phase 0: Static PE, .NET, Secrets, Strings, Strings/AI Browser"]
        P1["Phase 1 (_run_stages_parallel): Binary Hardening, SCA/KEV, Authenticode, Host ACL/Firewall, Container, APK, SAST"]
        P2["Phase 2: PCAP Wire Dissectors (HTTP, TDS, PG, MQTT, HTTP/2) & TLS Probing"]
        P3["Phase 3: Electron ASAR, DLL Hijack Procmon, Decompile/Semgrep, IPC Pipes & State Diff"]
        P4["Phase 4 (--authorized): Post-Logout Memory Canaries & Frida API Hooks"]
        P0 --> P1 --> P2 --> P3 --> P4
    end

    subgraph TIR_MODS ["TIRnet / TIRad & Intelligence Pipeline"]
        NET["TIRnet (discovery, smb, tls, ntlm, live probes, M29–M33)"]
        AD["TIRad (ldap, kerberos, ad_posture, ad_acl, adcs ESC1-16, gpo_sysvol, entra, lifecycle, attack_path_engine)"]
        INTEL["Post-Processing M21–M25 & M40 (Validator, Evidence Repo, FP Manager, 7-Factor Risk, Remediation, Threat Intel)"]
        GOV["Policy-as-Code Gate (M19/M47), Cryptographic Seal (M20/M48), Ollama Triage (M14/M49)"]
        NET --> INTEL
        AD --> INTEL
        INTEL --> GOV
    end

    P04 --> OUT["Outputs: HTML, JSON, SARIF v2.1.0, PDF, CycloneDX 1.5 SBOM"]
    TIRNT --> OUT
    TIRNT --> DB["SQLite WAL Engagement Store v1–v4 (core/tir_database.py)"]
    DB --> UI["Loopback Web Workbench & /api/v1/* RBAC REST API (integrations/tir_web_ui.py)"]
    TIRNT --> SIEM["SIEM & Ticketing (CEF, SARIF, LEEF v2.0, OCSF, Webhooks, Jira/ServiceNow/GitHub)"]
```

---

## 2. Directory & Layer Structure

| Layer | Directory / Authoritative Files | Responsibilities |
|---|---|---|
| **CLI & Version** | `analyzer/__init__.py`, `analyzer/tirtcp.py` | Version constant (`1.0.0`), argument parsing, standalone DB/seal/SBOM/self-check maintenance commands, parallel Phase 1 execution, Phase 0–4 & TIRnet/TIRad orchestration. |
| **Core Schema & Compliance** | `analyzer/core/schema.py`, `compliance_loader.py`, `coverage.py`, `surface_inventory.py`, `validators.py`, `sddl.py` | Unified `Finding` & `ScanReport` schemas, finding deduplication, root-cause correlation, HTML/JSON/SARIF serialization, SDDL parsing, compliance mapping. |
| **Validation, Evidence, FP, Risk, Remediation (M21–M25)** | `analyzer/core/finding_validator.py`, `evidence_intelligence.py`, `false_positive_manager.py`, `risk_scoring.py`, `remediation_verifier.py` | Multi-method corroboration & conflict/staleness detection, SHA-256 evidence repo & ZIP export, expiry-bound suppressions & auto-reopening, 7-factor contextual risk score, closure proof & residual risk. |
| **Enterprise Governance & Distributed Ops (M19–M20, M34–M39, M43–M50)** | `analyzer/core/tir_database.py`, `enterprise_manager.py`, `enterprise_workflow.py`, `distributed_coordinator.py`, `governance_rbac.py`, `policy_gate.py`, `workspace_seal.py`, `product_security.py`, `credential_vault.py`, `self_hardening.py` | SQLite v1–v4 (WAL mode, 20 tables), multi-client tenant isolation, RBAC token principals, workflow state machine, distributed sharding/merge, fail-closed policy gates, HMAC/SHA-256 seals, DPAPI vault, DB backup/restore, CycloneDX SBOM, self-security AST scanner. |
| **Static, Host, Network & Runtime Modules** | `analyzer/modules/static_audit/`, `host_offline/`, `host_posture/`, `container_audit/`, `mobile_companion/`, `network/`, `network_protocol/`, `runtime/`, `runtime_gated/`, `runtime_memory/`, `asset_intel/`, `supply_chain/` | 4-phase thick-client analyzers, PE/ASAR/.NET/Qt/APK inspection, PCAP wire dissectors (`network_protocol/wire_dissectors.py`), offline/local HTTP checks, Frida trace & memory dump canary audits. |
| **TIRnet & TIRad Engines** | `analyzer/modules/tirnet/`, `analyzer/modules/tirad/`, `analyzer/modules/online_intel/` | 18 TIRnet modules (`discovery`, `smb_audit`, `tls_internal_audit`, `ntlm_relay_audit`, `live_service_probes`, `windows_endpoint_baseline`, `network_segmentation_audit`, `dns_security_audit`, `remote_mgmt_audit`, `db_middleware_audit`, etc.), 12 TIRad modules (`ldap_audit`, `kerberos_audit`, `ad_posture_audit`, `ad_acl_audit`, `adcs_audit`, `adcs_advanced_audit`, `entra_hybrid_audit`, `identity_lifecycle_audit`, `attack_path_engine`, etc.), and 3 threat-intel enrichers (`intel_enricher`, `ip_reputation_enricher`, `threat_intel_feed`). |
| **Integrations & Reporting** | `analyzer/integrations/` (`tir_web_ui.py`, `siem_exporter.py`, `ticketing_connector.py`, `api_and_webhooks.py`), `analyzer/reporting/` (`tirnet_tirad_report.py`, `csv_exporter.py`), `analyzer/core/pdf_exporter.py`, `sbom_exporter.py` | Loopback RBAC REST API (`/api/v1/*`) & Web Workbench HTML UI, CEF/SARIF/LEEF v2.0/OCSF exporters, Jira/ServiceNow/GitHub ticket builders, threshold-gated webhooks, HTML/PDF Executive & Technical reports, CSV, CycloneDX SBOM. |
| **Offline Host & AD Collectors** | `collector/collect_host.py`, `scripts/collect_ad_offline.ps1`, `scripts/dynamic_capture.ps1` | Standalone target collectors producing JSON/state-diff artifacts for air-gapped analysis without installing TIRtcp on production targets. |
| **Configuration** | `config/*.yaml`, `config/*.json` | Authoritative YAML/JSON policies, compliance mappings, vulnerability DB, risk weights, assessment profiles, and threat intel feed templates. |
| **Automation & Verification Scripts** | `scripts/*.ps1`, `scripts/*.py`, `scripts/run_selftest.sh`, `scripts/archive/` | PyInstaller release builder (`build_release.ps1`), consolidated acceptance gate (`verify_release_acceptance.ps1`), AST hygiene gate (`code_hygiene_check.py`), Windows deploy/recovery (`deploy_and_recover.ps1`), offline update packager (`package_offline_update.py`), scheduler (`schedule_tirnet_assessment.ps1`). |

---

## 3. Data Flow & Integrity Boundaries

1. **Non-Invasive Read-Only Default:** Network and AD sweeps default to `--assessment-mode unauth`. Active runtime probing requires `--authorized` (for Phase 4 thick-client memory/hooks) or explicit CIDRs in `--tirnet-allowlist` / `--scope-file`.
2. **Database Concurrency & Integrity:** `analyzer/core/tir_database.py` enables SQLite `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA foreign_keys=ON`, and `PRAGMA busy_timeout=5000`. Before workspace sealing (`analyzer/core/workspace_seal.py`), transient SQLite WAL frames are checkpointed via `PRAGMA wal_checkpoint(TRUNCATE)`, and `-wal`/`-shm` temporary sidecars are excluded so sealed directories validate deterministically under `--verify-seal`.
3. **Secret Hygiene:** Pre-report secret redaction runs in `schema.py` / `credential_vault.py`; Ollama prompts undergo PII/secret scrubbing and prompt-injection filtering (`ollama_triage.py`); offline update packages require HMAC signature verification and strictly monotonic semantic version anti-downgrade (`governance_and_profiles.py`).
4. **Fail-Closed Gates:** Missing HMAC keys when `--require-auth`/HMAC verification is requested, invalid policy YAML, blocked surfaces under `--policy-gate`, or expired suppressions under `--strict-suppression` fail closed rather than silently passing.
