# TIRtcp v1.0.0 — 10-Minute Quick Start Guide

**Goal:** Run your first security assessment, open the report, and verify deliverables in under 10 minutes without writing code.

---

## Step 1 — Launch Your Terminal & Set UTF-8 (Windows PowerShell)

Open **Windows PowerShell**, navigate to your TIRtcp installation folder, and run:

```powershell
Set-Location C:\Tools\TIRtcp
$env:PYTHONIOENCODING = "utf-8"
.\dist\TIRtcp_win64\tirtcp.exe --self-security-check
```

**Expected Result:** `"passed": true` with `"files_scanned": 139` and `[ExitCode: 0]`.

---

## Step 2 — Run Your First Offline Thick-Client Audit (3 Minutes)

Run TIRtcp against a sample binary and PCAP included in `TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\`:

```powershell
.\dist\TIRtcp_win64\tirtcp.exe `
  --target .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\unsigned_client_stub.exe `
  --pcap .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\cleartext_http.pcap `
  --compliance bfsi `
  --no-active-probe `
  --sbom --pdf `
  --engagement-id ENG-QUICKSTART-01 `
  --output .\reports\quickstart_tc
```

**Where to Open Results:** Open `.\reports\quickstart_tc\tirtcp_unsigned_client_stub.html` (or `.pdf`) in Microsoft Edge. Look for `Fail=2` (`TCP-SIG-001` unsigned PE and `TCP-NET-001` cleartext HTTP credentials).

---

## Step 3 — Run Your First Air-Gapped Infrastructure & AD Audit (4 Minutes)

```powershell
.\dist\TIRtcp_win64\tirtcp.exe `
  --target .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\scope_targets.txt `
  --tirnet-profile airgapped_offline `
  --tirnet-snapshot-json .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_net_snapshot.json `
  --tirad-offline-bundle .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_ad_snapshot.json `
  --history-db .\data\quickstart.db `
  --seal-evidence `
  --engagement-id ENG-QUICKSTART-02 `
  --output .\reports\quickstart_infra
```

**Where to Open Results:**
- Executive Summary: `.\reports\quickstart_infra\tirnet_tirad\tirnet_tirad_executive.html`
- Detailed Technical Report + AD Attack Paths: `.\reports\quickstart_infra\tirnet_tirad\tirnet_tirad_technical.html`

---

## Step 4 — Seal Check & Next Steps

Verify cryptographic evidence integrity on the generated folder:
```powershell
.\dist\TIRtcp_win64\tirtcp.exe --verify-seal .\reports\quickstart_infra\tirnet_tirad
```
Look for `"verified": true` (`ExitCode: 0`). For live Web UI exploration, SIEM/ticketing exports, and AD collector instructions, continue to `01_User_Manual\TIRtcp_User_Manual.html` and `08_Training\Practical_Exercises\`.
