"""
TIRtcp Developer-Friendly Remediation & Traceability Engine (Phase 2 - Domain 11)
Enriches findings with:
  - Root cause explanation
  - Exact source line reference or binary hex file offset (0x...)
  - Insecure vs. Secure code implementation examples
  - Vendor / Microsoft / CWE documentation references
  - Step-by-step verification command to confirm remediation
"""

from __future__ import annotations

from typing import Any, Dict

REMEDIATION_KNOWLEDGE_BASE: Dict[str, Dict[str, str]] = {
    "TCP-SAST-MEM-001": {
        "root_cause": "Unbounded memory/string copy APIs allow stack or heap buffer overflows when processing untrusted IPC, file, or network input.",
        "insecure_example": 'char buf[128];\nstrcpy(buf, untrusted_input); // No bounds check',
        "secure_example": 'char buf[128];\nstrncpy_s(buf, sizeof(buf), untrusted_input, _TRUNCATE);',
        "vendor_docs": "https://learn.microsoft.com/en-us/cpp/c-runtime-library/security-features-in-the-crt",
        "verification_step": "Recompile with /GS /sdl, re-run TIRtcp static audit, and confirm zero banned CRT imports remain.",
    },
    "TCP-SAST-REG-001": {
        "root_cause": "Application writes configuration or autostart entries to writable registry hives or unquoted service paths.",
        "insecure_example": 'RegSetValueExA(hKey, "Updater", 0, REG_SZ, (BYTE*)"C:\\\\Program Files\\\\My App\\\\svc.exe", len);',
        "secure_example": 'RegSetValueExW(hKey, L"Updater", 0, REG_SZ, (BYTE*)L"\\"C:\\\\Program Files\\\\My App\\\\svc.exe\\"", len);',
        "vendor_docs": "https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew",
        "verification_step": "Inspect HKLM\\SYSTEM\\CurrentControlSet\\Services\\<ServiceName> ImagePath to verify enclosing double quotes.",
    },
    "TCP-SAST-TMP-001": {
        "root_cause": "Predictable temporary file names in shared directories enable symlink/junction race attacks (CWE-377).",
        "insecure_example": 'tmp_path = "C:\\\\Windows\\\\Temp\\\\app_session.tmp"\nopen(tmp_path, "w").write(token)',
        "secure_example": 'import tempfile\nwith tempfile.NamedTemporaryFile(prefix="app_", delete=True) as tf:\n    tf.write(token)',
        "vendor_docs": "https://cwe.mitre.org/data/definitions/377.html",
        "verification_step": "Monitor file creation in Procmon during execution to confirm %LOCALAPPDATA% randomized temp files are used.",
    },
    "TCP-DAST-PROC-001": {
        "root_cause": "Thick-client spawns command interpreters or LOLBins (cmd.exe, powershell.exe, mshta.exe) as child processes.",
        "insecure_example": 'subprocess.Popen(f"cmd.exe /c {user_arg}", shell=True)',
        "secure_example": 'subprocess.run(["C:\\\\Path\\\\To\\\\Helper.exe", "--mode", "safe"], shell=False, check=True)',
        "vendor_docs": "https://attack.mitre.org/techniques/T1059/",
        "verification_step": "Capture a fresh Procmon trace during workflow execution and verify zero child cmd/powershell processes spawn.",
    },
    "TCP-NET-DNS-001": {
        "root_cause": "High-entropy or excessively long DNS queries indicate potential DNS tunneling / covert C2 exfiltration.",
        "insecure_example": "nslookup <base64_encoded_payload>.attacker-tunnel.example.com",
        "secure_example": "Restrict outbound UDP/TCP 53 to internal enterprise DNS resolvers and block unauthorized external domains.",
        "vendor_docs": "https://attack.mitre.org/techniques/T1071/004/",
        "verification_step": "Re-capture PCAP traffic and confirm DNS queries resolve solely allowlisted corporate domains.",
    },
}


def build_developer_remediation_card(
    rule_key: str,
    affected_location: str,
    priority: str = "High",
) -> Dict[str, Any]:
    kb = REMEDIATION_KNOWLEDGE_BASE.get(rule_key, {})
    return {
        "rule_key": rule_key,
        "traceable_location": affected_location,
        "priority": priority,
        "root_cause": kb.get("root_cause", "Insecure API, configuration, or protocol behavior detected."),
        "insecure_implementation": kb.get("insecure_example", ""),
        "recommended_secure_implementation": kb.get("secure_example", ""),
        "vendor_documentation": kb.get("vendor_docs", "https://cwe.mitre.org/"),
        "verification_steps": kb.get("verification_step", "Apply remediation and re-run TIRtcp to verify finding closure."),
    }
