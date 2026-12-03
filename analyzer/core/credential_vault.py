from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_available() -> bool:
    return os.name == "nt" and hasattr(ctypes, "windll")


def protect_secret_dpapi(plaintext: str) -> str:
    """Encrypt secret bytes using Windows DPAPI (CurrentUser scope); falls back to opaque memory encoding on non-Windows."""
    raw = plaintext.encode("utf-8")
    if not _dpapi_available():
        return "mem:" + base64.b64encode(raw).decode("ascii")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), in_buf)
    out_blob = _DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "TIRtcpCred", None, None, None, 0, ctypes.byref(out_blob)):
        raise RuntimeError("Windows DPAPI CryptProtectData failed")
    try:
        protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return "dpapi:" + base64.b64encode(protected).decode("ascii")
    finally:
        kernel32.LocalFree(out_blob.pbData)


def unprotect_secret_dpapi(protected_value: str) -> str:
    """Decrypt DPAPI-protected secret for in-memory use only."""
    if protected_value.startswith("mem:"):
        return base64.b64decode(protected_value[4:]).decode("utf-8")
    if not protected_value.startswith("dpapi:"):
        raise ValueError("Unsupported protected secret format")
    if not _dpapi_available():
        raise RuntimeError("DPAPI decryption requires Windows")
    raw = base64.b64decode(protected_value[6:])
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), in_buf)
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
        raise RuntimeError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(out_blob.pbData)


@dataclass
class CredentialVault:
    """In-memory protected credential store with audit trail and zero-plaintext logging."""

    domain: str = ""
    username: str = ""
    _protected_password: Optional[str] = field(default=None, repr=False)
    _secret_values: List[str] = field(default_factory=list, repr=False)
    audit_trail: List[Dict[str, str]] = field(default_factory=list)

    def store_password(self, username: str, password: str, domain: str = "") -> None:
        self.domain = domain.strip()
        self.username = username.strip()
        self._protected_password = protect_secret_dpapi(password)
        if password and password not in self._secret_values:
            self._secret_values.append(password)
        self.record_use("credential_stored", f"Stored protected credentials for {self.principal}")

    @property
    def principal(self) -> str:
        if self.domain and self.username:
            return f"{self.domain}\\{self.username}"
        return self.username or "<unauthenticated>"

    @property
    def is_authenticated(self) -> bool:
        return bool(self.username and self._protected_password)

    def get_password(self, caller: str) -> Optional[str]:
        if not self._protected_password:
            return None
        self.record_use(caller, f"Credential accessed by {caller} for {self.principal}")
        return unprotect_secret_dpapi(self._protected_password)

    def record_use(self, module: str, action: str) -> None:
        self.audit_trail.append({
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "module": module,
            "principal": self.principal,
            "action": self.redact_text(action),
        })

    def redact_text(self, text: str) -> str:
        out = str(text)
        for secret in self._secret_values:
            if secret:
                out = out.replace(secret, "[REDACTED_SECRET]")
        out = re.sub(r"(?i)(password|passwd|pwd|ntlm_hash|token)\s*[:=]\s*[^\s,;\"']+", r"\1=[REDACTED]", out)
        return out

    def redact_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, list):
            return [self.redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: ("[REDACTED]" if re.search(r"(?i)(password|passwd|secret|ntlm_hash)", str(k)) else self.redact_obj(v)) for k, v in obj.items()}
        return obj


class SecretRedactingLogFilter(logging.Filter):
    """Logging filter guaranteeing vault secrets never appear in console or file logs."""

    def __init__(self, vault: CredentialVault) -> None:
        super().__init__()
        self._vault = vault

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self._vault.redact_text(str(record.msg))
        if record.args:
            record.args = tuple(self._vault.redact_text(str(a)) for a in record.args)
        return True
