"""
TIRtcp Enterprise Governance, RBAC & Evidence Encryption Vault (Phase 4 - Domain 13)
Provides:
  - Role-Based Access Control (admin, assessor, reviewer, auditor)
  - Optional HMAC-TOTP MFA code verification for privileged approvals/decryptions
  - Authenticated encryption/decryption of sensitive evidence artifacts
  - Immutable governance audit trail & formal report sign-off workflow
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROLE_PERMISSIONS: Dict[str, set[str]] = {
    "admin": {"scan:execute", "finding:waive", "report:approve", "evidence:encrypt", "evidence:decrypt", "config:manage"},
    "assessor": {"scan:execute", "evidence:encrypt", "evidence:decrypt"},
    "reviewer": {"finding:waive", "report:approve", "evidence:decrypt"},
    "auditor": {"report:read", "audit:read"},
}


def check_rbac_permission(role: str, action: str) -> bool:
    perms = ROLE_PERMISSIONS.get((role or "").strip().lower(), set())
    return action in perms


def verify_totp_code(secret_b32: str, code: str, window: int = 1) -> bool:
    """Verify a 6-digit RFC-6238 TOTP code using standard library hmac/hashlib."""
    clean_code = (code or "").strip()
    if len(clean_code) != 6 or not clean_code.isdigit():
        return False
    try:
        padded = secret_b32.strip().upper() + "=" * ((8 - len(secret_b32.strip()) % 8) % 8)
        key = base64.b32decode(padded, casefold=True)
    except Exception:
        return False

    counter = int(time.time()) // 30
    for offset in range(-window, window + 1):
        msg = struct.pack(">Q", counter + offset)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        pos = digest[-1] & 0x0F
        truncated = struct.unpack(">I", digest[pos : pos + 4])[0] & 0x7FFFFFFF
        if f"{truncated % 1_000_000:06d}" == clean_code:
            return True
    return False


def _derive_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    master = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 100_000, dklen=64)
    return master[:32], master[32:]


def encrypt_evidence_bytes(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt sensitive evidence using authenticated SHA-256 CTR + HMAC-SHA256 envelope."""
    salt = os.urandom(16)
    nonce = os.urandom(16)
    enc_key, mac_key = _derive_keys(passphrase, salt)

    out = bytearray(len(plaintext))
    block_idx = 0
    for offset in range(0, len(plaintext), 32):
        ks = hashlib.sha256(enc_key + nonce + struct.pack(">I", block_idx)).digest()
        chunk = plaintext[offset : offset + 32]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ ks[i]
        block_idx += 1

    header = b"TIRENC01" + salt + nonce
    tag = hmac.new(mac_key, header + bytes(out), hashlib.sha256).digest()
    return header + tag + bytes(out)


def decrypt_evidence_bytes(blob: bytes, passphrase: str) -> bytes:
    """Verify HMAC tag and decrypt a TIRENC01 evidence envelope."""
    if len(blob) < 72 or blob[:8] != b"TIRENC01":
        raise ValueError("Invalid encrypted evidence header")
    salt = blob[8:24]
    nonce = blob[24:40]
    tag = blob[40:72]
    ciphertext = blob[72:]
    enc_key, mac_key = _derive_keys(passphrase, salt)

    expected_tag = hmac.new(mac_key, blob[:40] + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Evidence integrity check failed (invalid passphrase or tampered data)")

    out = bytearray(len(ciphertext))
    block_idx = 0
    for offset in range(0, len(ciphertext), 32):
        ks = hashlib.sha256(enc_key + nonce + struct.pack(">I", block_idx)).digest()
        chunk = ciphertext[offset : offset + 32]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ ks[i]
        block_idx += 1
    return bytes(out)


class GovernanceManager:
    """Tracks operator actions, enforces RBAC, and records formal assessment approvals."""

    def __init__(self, audit_log_path: Path) -> None:
        self.audit_log_path = audit_log_path
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)

    def record_event(self, operator: str, role: str, action: str, detail: Dict[str, Any]) -> Dict[str, Any]:
        allowed = check_rbac_permission(role, action)
        entry = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "operator": operator,
            "role": role,
            "action": action,
            "authorized": allowed,
            "detail": detail,
        }
        with self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        if not allowed:
            raise PermissionError(f"Role {role!r} is not authorized for action {action!r}")
        return entry

    def approve_assessment(
        self,
        operator: str,
        role: str,
        engagement_id: str,
        report_sha256: str,
        notes: str = "",
        mfa_secret: Optional[str] = None,
        mfa_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        if mfa_secret is not None and not verify_totp_code(mfa_secret, mfa_code or ""):
            raise PermissionError("Invalid MFA verification code for assessment approval")
        return self.record_event(
            operator=operator,
            role=role,
            action="report:approve",
            detail={
                "engagement_id": engagement_id,
                "report_sha256": report_sha256,
                "approval_notes": notes,
            },
        )
