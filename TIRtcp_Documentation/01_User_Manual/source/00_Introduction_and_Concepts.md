# Chapter 0 — Introduction, Concepts & Platform Architecture

**Document:** TIRtcp End-User Operational Manual (`v1.0.0`)  
**Target Audience:** Security Analysts, SOC Engineers, Infrastructure & Active Directory Assessors, Assessment Leads

---

## 1. What Is TIRtcp?

**TIRtcp** is an offline-first cybersecurity assessment platform used to inspect Windows thick-client applications, host security configurations, network packet captures, internal infrastructure services (**TIRnet**), Active Directory / Entra ID environments (**TIRad**), and compliance controls in one unified workflow.

Unlike fragmented single-purpose tools, TIRtcp runs from a single command (`tirtcp.exe` or `python -m analyzer.tirtcp`) and produces standardized evidence and management reports (`HTML`, `PDF`, `JSON`, `SARIF v2.1.0`, `CSV`, and `CycloneDX 1.5 SBOM`).

---

## 2. High-Level Architecture for Analysts

```
+-------------------------------------------------------------------------+
|                    Analyst Workstation (TIRtcp v1.0.0)                  |
|                                                                         |
|  1. Inputs                                                              |
|     - Binary / Installer / Folder / ASAR / APK (--target)               |
|     - PCAP / Procmon CSV / Memory Dump / Frida Hooks                    |
|     - Offline Host / AD / Entra / Segmentation JSONs                    |
|                                                                         |
|  2. Safe Execution Engine                                               |
|     - Default Mode: Read-Only / Offline Static & Posture Audit          |
|     - Active Runtime Memory/Hooks: Locked unless --authorized is passed |
|     - Network Sweeps: Restricted to --tirnet-allowlist / --scope-file   |
|                                                                         |
|  3. Post-Processing & Governance (M21–M50)                              |
|     - Finding Validation (Confirmed / Probable / Potential)             |
|     - SHA-256 Evidence Repository + Cryptographic Seal (SEAL_MANIFEST)  |
|     - 7-Factor Contextual Risk Score & Remediation Closure Verification |
|     - SQLite History Database (--history-db) + Loopback Web UI          |
+-------------------------------------------------------------------------+
```

---

## 3. Essential Cybersecurity Terminology Used in TIRtcp

| Term | Plain-Language Meaning for Analysts |
|---|---|
| **Thick Client** | A desktop application installed directly on Windows (`.exe`, `.dll`, `.NET`, Electron, Qt) rather than running purely in a remote browser. |
| **ASLR / DEP / CFG / CET** | Built-in Windows binary exploit protections that make memory-corruption attacks much harder to exploit. |
| **Authenticode (PKCS#7)** | Cryptographic signature proving who published a Windows binary and whether the file was modified after signing. |
| **PCAP / Wire Dissection** | Packet capture files (`.pcap` / `.pcapng`) inspected offline to find unencrypted logins or weak TLS ciphers over HTTP, SQL, PostgreSQL, or MQTT. |
| **DLL Search-Order Hijacking** | When a Windows program tries to load a missing DLL from an application folder that non-admin users can write to (`Procmon` captures this behavior). |
| **Tier-0 Asset (Active Directory)** | Identity systems whose compromise gives attackers full control of the entire domain (Domain Controllers, Domain Admins, Enterprise CA servers, AD Connect). |
| **ADCS (ESC1–ESC16)** | Active Directory Certificate Services misconfigurations where low-privileged users can request certificates impersonating administrators. |
| **Attack-Path Chokepoint (`M18`)** | A single permission or node where breaking one link removes multiple paths to Domain Admin. |
| **Policy-as-Code Gate (`M19`/`M47`)** | Automated pass/fail release check (`baseline_audit`, `strict_production`, `bfsi_regulated`) that blocks sign-off (`exit code 2`) if thresholds fail. |
| **Workspace Seal (`M20`/`M48`)** | Cryptographic SHA-256/HMAC manifest (`SEAL_MANIFEST.json`) proving deliverables were not altered after assessment completion. |
