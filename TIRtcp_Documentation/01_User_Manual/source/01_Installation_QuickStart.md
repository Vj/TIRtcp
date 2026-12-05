# Chapter 1 — Installation, Setup & Verification

For full multi-terminal instructions (`.ps1`, `.bat`, `.sh`, `.py`) see `..\02_Installation_Guide\Installation_Guide.md`.

---

## 1. Two Ways to Run TIRtcp v1.0.0

| Option | Best For | Requirements | Entrypoint |
|---|---|---|---|
| **Option A: Portable Windows Bundle** | Field analysts & air-gapped jump boxes | Windows 10/11 or Server 2019+ (No Python needed) | `dist\TIRtcp_win64\tirtcp.exe` |
| **Option B: Python `.venv` Installation** | Assessment labs, CI runners, helper scripts & Linux/WSL | Python `3.10–3.14` + `requirements.txt` | `.\.venv\Scripts\python.exe -m analyzer.tirtcp` |

---

## 2. Five-Step Windows PowerShell Setup Checklist

```powershell
# Step 1: Enter workspace
Set-Location C:\Tools\TIRtcp

# Step 2: Set UTF-8 console encoding for Windows PowerShell
$env:PYTHONIOENCODING = "utf-8"

# Step 3: Activate virtual environment (if using Python source mode)
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1

# Step 4: Verify self-security & package health
.\dist\TIRtcp_win64\tirtcp.exe --self-security-check

# Step 5: View full CLI usage options
.\dist\TIRtcp_win64\tirtcp.exe --help
```

![Figure 1: CLI Help and Built-In Self-Security Check](../../09_Screenshots/Fig_01_CLI_Help_and_Verification.png)
*Figure 1 — CLI Help header and `--self-security-check` JSON output confirming `passed: true` across 139 scanned source files.*
