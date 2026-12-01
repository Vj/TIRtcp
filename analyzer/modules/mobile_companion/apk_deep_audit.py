from __future__ import annotations

import re
import struct
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity

DANGEROUS_PERMS = [
    "CAMERA",
    "RECORD_AUDIO",
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "POST_NOTIFICATIONS",
    "USE_BIOMETRIC",
    "USE_FINGERPRINT",
    "READ_SMS",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
    "WRITE_EXTERNAL_STORAGE",
]

TOSTRING_SECRET_RE = re.compile(
    rb"(?:bearerToken|accessToken|refreshToken|apiKey|clientSecret)\s*=",
    re.IGNORECASE,
)


def inspect_elf_hardening(raw: bytes) -> Dict[str, Any]:
    """Pure-Python ELF32/ELF64 parser checking Stack Canary, FORTIFY, RELRO, and symbol stripping."""
    if len(raw) < 64 or raw[:4] != b"\x7fELF":
        return {"valid_elf": False}

    ei_class = raw[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = raw[5]   # 1 = little-endian, 2 = big-endian
    endian = "<" if ei_data == 1 else ">"

    stripped = True
    has_relro = False
    try:
        if ei_class == 2:
            e_phoff, e_shoff = struct.unpack_from(endian + "QQ", raw, 32)
            e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(endian + "HHHH", raw, 54)
            for i in range(min(e_shnum, 256)):
                off = e_shoff + i * e_shentsize
                if off + 8 <= len(raw):
                    sh_type = struct.unpack_from(endian + "I", raw, off + 4)[0]
                    if sh_type == 2:  # SHT_SYMTAB
                        stripped = False
                        break
            for i in range(min(e_phnum, 128)):
                off = e_phoff + i * e_phentsize
                if off + 4 <= len(raw):
                    p_type = struct.unpack_from(endian + "I", raw, off)[0]
                    if p_type == 0x6474E552:  # PT_GNU_RELRO
                        has_relro = True
                        break
        elif ei_class == 1:
            e_phoff, e_shoff = struct.unpack_from(endian + "II", raw, 28)
            e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(endian + "HHHH", raw, 42)
            for i in range(min(e_shnum, 256)):
                off = e_shoff + i * e_shentsize
                if off + 8 <= len(raw):
                    sh_type = struct.unpack_from(endian + "I", raw, off + 4)[0]
                    if sh_type == 2:
                        stripped = False
                        break
            for i in range(min(e_phnum, 128)):
                off = e_phoff + i * e_phentsize
                if off + 4 <= len(raw):
                    p_type = struct.unpack_from(endian + "I", raw, off)[0]
                    if p_type == 0x6474E552:
                        has_relro = True
                        break
    except struct.error:
        pass

    has_canary = b"__stack_chk_fail" in raw or b"__stack_chk_guard" in raw
    has_fortify = bool(re.search(rb"__[a-z0-9_]+_chk\x00", raw))
    return {
        "valid_elf": True,
        "bits": 64 if ei_class == 2 else 32,
        "has_canary": has_canary,
        "has_fortify": has_fortify,
        "has_relro": has_relro,
        "stripped": stripped,
    }


def _load_apk_blobs(target: Path) -> Dict[str, bytes]:
    blobs: Dict[str, bytes] = {}
    if target.is_file() and zipfile.is_zipfile(target):
        with zipfile.ZipFile(target, "r") as zf:
            for name in zf.namelist():
                lower = name.lower()
                if (
                    lower == "androidmanifest.xml"
                    or lower.endswith("network_security_config.xml")
                    or lower.endswith(".dex")
                    or lower.endswith(".smali")
                    or lower.endswith(".java")
                    or lower.endswith(".so")
                ):
                    try:
                        blobs[name] = zf.read(name)
                    except Exception:
                        continue
    elif target.is_dir():
        for p in target.rglob("*"):
            if not p.is_file():
                continue
            lower = p.name.lower()
            if (
                lower in ("androidmanifest.xml", "network_security_config.xml")
                or p.suffix.lower() in (".dex", ".smali", ".java", ".so")
            ):
                try:
                    blobs[str(p.relative_to(target)).replace("\\", "/")] = p.read_bytes()
                except Exception:
                    continue
    return blobs


def audit_apk_deep(target: Path) -> List[Finding]:
    """
    Deep static audit for Android companion APKs or decoded apktool/JADX folders covering
    Testbed 1 mobile findings:
      - TB1-001: Cleartext HTTP permitted in Manifest / network_security_config (TCP-APK-NET-001)
      - TB1-003/004: BiometricPrompt without CryptoObject / Keystore without auth binding (TCP-APK-BIO-001)
      - TB1-005: Missing FLAG_SECURE on sensitive/vault screens (TCP-APK-SCR-001)
      - TB1-006: Exported activity custom action -> WebView.loadUrl() (TCP-APK-INT-001)
      - TB1-007: QR/barcode scanner -> WebView.loadUrl() without preview/consent check (TCP-APK-QR-001)
      - TB1-009: Dangerous runtime permissions inventory (TCP-APK-PERM-001)
      - TB1-010: Native .so missing stack canary / FORTIFY / symbol stripping (TCP-APK-SO-001)
      - toString(): Bearer token exposure in object string representation (TCP-APK-STR-001)
    """
    if not target.exists():
        return []

    blobs = _load_apk_blobs(target)
    if not blobs:
        return []

    findings: List[Finding] = []
    manifest_bytes = b"".join(v for k, v in blobs.items() if k.lower().endswith("androidmanifest.xml"))
    nsc_bytes = b"".join(v for k, v in blobs.items() if k.lower().endswith("network_security_config.xml"))
    code_bytes = b"\n".join(v for k, v in blobs.items() if k.lower().endswith((".dex", ".smali", ".java")))
    manifest_text = manifest_bytes.decode("utf-8", errors="ignore") + manifest_bytes.decode("utf-16le", errors="ignore")
    nsc_text = nsc_bytes.decode("utf-8", errors="ignore") + nsc_bytes.decode("utf-16le", errors="ignore")

    # 1. Cleartext Traffic Permitted (TB1-001, CWE-319)
    manifest_cleartext = (
        'usesCleartextTraffic="true"' in manifest_text
        or "usesCleartextTraffic" in manifest_text and 'usesCleartextTraffic="false"' not in manifest_text
    )
    nsc_cleartext = 'cleartextTrafficPermitted="true"' in nsc_text
    if manifest_cleartext or nsc_cleartext:
        findings.append(
            Finding(
                check_id="TCP-APK-NET-001",
                title="Insecure Android Network Security Configuration — Cleartext HTTP Permitted (TB1-001)",
                category="Mobile Companion Security",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_asset=str(target),
                summary=(
                    "APK configuration enables cleartext HTTP traffic "
                    f"(AndroidManifest={manifest_cleartext}, network_security_config={nsc_cleartext}) (CWE-319)."
                ),
                evidence={
                    "manifest_uses_cleartext": manifest_cleartext,
                    "nsc_cleartext_permitted": nsc_cleartext,
                    "cwe": "CWE-319",
                    "ref": "TB1-001",
                },
                remediation="Set android:usesCleartextTraffic='false' and base-config cleartextTrafficPermitted='false'; scope cleartext narrowly if browser rendering requires it.",
            )
        )

    # 2. Bearer Token Exposed in toString() (CWE-200)
    secret_hits = sorted({m.group(0).decode("ascii", errors="ignore") for m in TOSTRING_SECRET_RE.finditer(code_bytes)})
    if secret_hits and (b"toString" in code_bytes or b"StringBuilder" in code_bytes):
        findings.append(
            Finding(
                check_id="TCP-APK-STR-001",
                title="Sensitive Bearer Token Exposure Through Object toString() Representation",
                category="Mobile Companion Security",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_asset=str(target),
                summary=f"Decompiled/DEX bytecode contains credential serialization label(s) {secret_hits} alongside toString()/StringBuilder (CWE-200).",
                evidence={"matched_labels": secret_hits, "cwe": "CWE-200"},
                remediation="Remove sensitive token fields from toString() methods or replace them with REDACTED.",
            )
        )

    # 3. BiometricPrompt without CryptoObject / Keystore without Auth Binding (TB1-003 & TB1-004)
    has_biometric = b"BiometricPrompt" in code_bytes
    has_keystore = b"KeyGenParameterSpec" in code_bytes or b"AndroidKeyStore" in code_bytes
    has_crypto_obj = b"CryptoObject" in code_bytes
    has_user_auth = b"setUserAuthenticationRequired" in code_bytes
    if (has_biometric and not has_crypto_obj) or (has_keystore and not has_user_auth):
        findings.append(
            Finding(
                check_id="TCP-APK-BIO-001",
                title="Biometric App-Lock / Keystore Vault Missing Cryptographic User-Authentication Binding (TB1-003/004)",
                category="Mobile Companion Security",
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_asset=str(target),
                summary=(
                    f"Biometric/Keystore implementation lacks CryptoObject ({has_crypto_obj}) or "
                    f"setUserAuthenticationRequired ({has_user_auth}), enabling in-process lock bypass and vault decryption (CWE-287/CWE-522)."
                ),
                evidence={
                    "biometric_prompt_present": has_biometric,
                    "crypto_object_present": has_crypto_obj,
                    "keystore_present": has_keystore,
                    "user_auth_required_present": has_user_auth,
                    "cwe": "CWE-287",
                    "ref": "TB1-003/TB1-004",
                },
                remediation="Create Keystore keys with setUserAuthenticationRequired(true) and bind decryption to a BiometricPrompt.CryptoObject.",
            )
        )

    # 4. Missing FLAG_SECURE on Sensitive Vault/Password Screens (TB1-005)
    has_sensitive_ui = any(tok in code_bytes for tok in (b"password_vault", b"AppLock", b"MainActivity", b"SavedPassword"))
    has_flag_secure = b"FLAG_SECURE" in code_bytes or b"setRecentsScreenshotEnabled" in code_bytes
    if has_sensitive_ui and not has_flag_secure:
        findings.append(
            Finding(
                check_id="TCP-APK-SCR-001",
                title="Sensitive Android Screens Lack FLAG_SECURE Screen-Capture Protection (TB1-005)",
                category="Mobile Companion Security",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_asset=str(target),
                summary="Sensitive credential/vault UI components do not reference FLAG_SECURE or setRecentsScreenshotEnabled (CWE-200).",
                evidence={"flag_secure_detected": False, "cwe": "CWE-200", "ref": "TB1-005"},
                remediation="Apply WindowManager.LayoutParams.FLAG_SECURE (and setRecentsScreenshotEnabled(false) on Android 13+) on sensitive activities.",
            )
        )

    # 5. Exported Activity Forced Navigation -> WebView.loadUrl (TB1-006)
    has_exported = 'exported="true"' in manifest_text or "MainActivity" in manifest_text
    has_load_url = b"loadUrl" in code_bytes
    has_custom_open = b"OPEN_WEB_APP" in code_bytes or b"getDataString" in code_bytes
    if has_exported and has_load_url and has_custom_open:
        findings.append(
            Finding(
                check_id="TCP-APK-INT-001",
                title="Exported Activity May Allow Intent-Based Forced WebView Navigation (TB1-006)",
                category="Mobile Companion Security",
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_asset=str(target),
                summary="Exported activity handles custom web-open intent actions coupled with WebView.loadUrl() (CWE-939/CWE-601).",
                evidence={"exported_activity": True, "loadUrl_present": True, "custom_open_action": True, "cwe": "CWE-939", "ref": "TB1-006"},
                remediation="Validate incoming intent URIs against a strict first-party HTTPS allowlist or move internal actions to non-exported activities.",
            )
        )

    # 6. QR / Barcode Scanner -> WebView.loadUrl Auto-Navigation (TB1-007)
    has_qr = any(tok in code_bytes for tok in (b"mlkit.vision.barcode", b"BarcodeScanning", b"zxing", b"QR"))
    if has_qr and has_load_url:
        findings.append(
            Finding(
                check_id="TCP-APK-QR-001",
                title="QR Scanner Navigates to WebView — Verify User Consent & URL Preview (TB1-007)",
                category="Mobile Companion Security",
                status=FindingStatus.OBSERVATION,
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                affected_asset=str(target),
                summary="APK combines barcode/QR scanning APIs with WebView.loadUrl(); verify that decoded URLs require user confirmation before navigation (CWE-357).",
                evidence={"qr_api_present": True, "loadUrl_present": True, "cwe": "CWE-357", "ref": "TB1-007"},
                remediation="Display the full decoded URL and require explicit user confirmation before opening scanned links.",
            )
        )

    # 7. Native .so Hardening Audit (TB1-010, CWE-693)
    weak_sos: List[Dict[str, Any]] = []
    for rel_path, raw in blobs.items():
        if not rel_path.lower().endswith(".so"):
            continue
        info = inspect_elf_hardening(raw)
        if not info.get("valid_elf"):
            continue
        gaps = []
        if not info["has_canary"]:
            gaps.append("no_stack_canary")
        if not info["has_fortify"]:
            gaps.append("no_fortify")
        if not info["stripped"]:
            gaps.append("symbols_not_stripped")
        if gaps:
            weak_sos.append({"library": rel_path, "gaps": gaps, **info})

    if weak_sos:
        findings.append(
            Finding(
                check_id="TCP-APK-SO-001",
                title="Bundled Native .so Library Missing Exploit-Mitigation Safeguards (TB1-010)",
                category="Mobile Companion Security",
                status=FindingStatus.FAIL,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_asset=str(target),
                summary=f"{len(weak_sos)} bundled native ELF .so librar(y/ies) lack stack canary, FORTIFY, or symbol stripping (CWE-693).",
                evidence={"weak_libraries": weak_sos[:15], "cwe": "CWE-693", "ref": "TB1-010"},
                remediation="Compile native code with -fstack-protector-strong, -D_FORTIFY_SOURCE=2, full RELRO, and strip release symbols; keep third-party prebuilts updated.",
            )
        )

    # 8. Dangerous Permissions Inventory (TB1-009, Informational)
    found_perms = [p for p in DANGEROUS_PERMS if p in manifest_text]
    if found_perms:
        findings.append(
            Finding(
                check_id="TCP-APK-PERM-001",
                title="Android Dangerous Runtime Permissions Inventory (TB1-009)",
                category="Mobile Companion Security",
                status=FindingStatus.OBSERVATION,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_asset=str(target),
                summary=f"Manifest declares {len(found_perms)} sensitive/dangerous permission(s): {', '.join(found_perms)}.",
                evidence={"permissions": found_perms, "ref": "TB1-009"},
                remediation="Confirm each permission maps to an active user-facing feature and request runtime permissions just-in-time.",
            )
        )

    return findings
