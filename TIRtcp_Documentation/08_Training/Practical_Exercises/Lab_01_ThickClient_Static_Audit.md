# Practical Lab 01 — Offline Thick-Client Static, PCAP & Procmon Security Audit

| Field | Lab Specification |
|---|---|
| **Objective** | Execute a complete offline security and BFSI compliance assessment on an unsigned Windows thick-client binary, inspect wire-protocol PCAP + Procmon CSV evidence, generate a CycloneDX SBOM + PDF report, and interpret severity classifications. |
| **Input Files** | `07_Sample_Assessments\Sample_Inputs\unsigned_client_stub.exe`, `cleartext_http.pcap`, `sample_procmon.csv` |
| **Preparation** | Confirm `dist\TIRtcp_win64\tirtcp.exe` exists and run `tirtcp.exe --self-security-check`. Set `$env:PYTHONIOENCODING = "utf-8"` in PowerShell. |
| **Execution (PowerShell)** | `.\dist\TIRtcp_win64\tirtcp.exe --target .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\unsigned_client_stub.exe --pcap .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\cleartext_http.pcap --procmon-csv .\TIRtcp_Documentation\07_Sample_Assessments\Sample_Inputs\sample_procmon.csv --compliance bfsi --engagement-id ENG-LAB-01 --no-active-probe --sbom --pdf --output .\reports\lab01` |
| **Expected Output** | Exit code `0`, Console summary showing `Fail=2 | Verified Pass=4` (`High=1`, `Medium=1`), `Overall Risk Score: 17/100 (Low Risk)`. |
| **Interpretation** | `Fail` findings highlight missing Authenticode digital signatures (`TCP-SIG-001`) and cleartext HTTP credentials in the PCAP (`TCP-NET-001`), mapped against PCI DSS v4.0 and RBI DPSC. `Tooling Gap` entries indicate optional decompilers (`ilspycmd`/`jadx`) were not installed on `PATH`. |
| **Evidence Location** | All raw findings and SHA-256 checksums reside inside `.\reports\lab01\tirtcp_unsigned_client_stub.json` and `.sarif`. |
| **Report Deliverable** | Open `.\reports\lab01\tirtcp_unsigned_client_stub.html` or `.pdf` plus the CycloneDX 1.5 dependency file `_sbom.cdx.json`. |

## Analyst Verification Exercise
1. Open the generated `tirtcp_unsigned_client_stub.html` report in Edge/Chrome.
2. Locate the `TCP-NET-001` cleartext HTTP finding and confirm sensitive password characters were redacted rather than leaked in clear text inside report artifacts.
3. Repeat the command adding `--fail-on high` and observe how TIRtcp exits with code `2` cleanly for CI/CD release gating.
