from __future__ import annotations

import hashlib
import hmac
import json
import socket
import struct
import threading
from pathlib import Path

from analyzer.core.schema import Confidence, Finding, FindingStatus, Severity
from analyzer.modules.tirnet.governance_and_profiles import (
    TirnetCheckpointManager,
    apply_triage_decisions,
    compute_remediation_verification,
    enforce_scope_allowlist,
    load_assessment_profile,
    verify_signed_offline_package,
)
from analyzer.modules.tirnet.live_service_probes import (
    probe_mssql_prelogin_live,
    probe_rdp_nla_live,
    probe_winrm_live,
)


def test_live_rdp_nla_probe_detects_missing_and_enforced_nla() -> None:
    def _run_mock_rdp(neg_type: int, neg_val: int) -> dict:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        def _serve():
            conn, _ = srv.accept()
            _ = conn.recv(512)
            resp = struct.pack(">BBH", 3, 0, 19) + bytes([14, 0xD0, 0, 0, 0, 0, 0]) + struct.pack("<BBHI", neg_type, 0, 8, neg_val)
            conn.sendall(resp)
            conn.close()
            srv.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        res = probe_rdp_nla_live("127.0.0.1", port=port, timeout=2.0)
        t.join(timeout=2.0)
        return res

    enforced = _run_mock_rdp(0x03, 0x00000005)
    assert enforced["reachable"] is True and enforced["nla_required"] is True

    weak = _run_mock_rdp(0x02, 0x00000000)
    assert weak["reachable"] is True and weak["nla_required"] is False


def test_live_mssql_tds_prelogin_and_winrm_probes() -> None:
    sql_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sql_srv.bind(("127.0.0.1", 0))
    sql_port = sql_srv.getsockname()[1]
    sql_srv.listen(1)

    def _serve_sql():
        conn, _ = sql_srv.accept()
        _ = conn.recv(512)
        body = struct.pack(">BHH", 0x01, 6, 1) + b"\xff" + b"\x00"
        pkt = struct.pack(">BBHHBB", 0x04, 0x01, 8 + len(body), 0, 0, 0) + body
        conn.sendall(pkt)
        conn.close()
        sql_srv.close()

    t1 = threading.Thread(target=_serve_sql, daemon=True)
    t1.start()
    sql_res = probe_mssql_prelogin_live("127.0.0.1", port=sql_port, timeout=2.0)
    t1.join(timeout=2.0)
    assert sql_res["reachable"] is True and sql_res["force_encryption"] is False

    wrm_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    wrm_srv.bind(("127.0.0.1", 0))
    wrm_port = wrm_srv.getsockname()[1]
    wrm_srv.listen(1)

    def _serve_winrm():
        conn, _ = wrm_srv.accept()
        _ = conn.recv(1024)
        conn.sendall(b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="WinRM"\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n')
        conn.close()
        wrm_srv.close()

    t2 = threading.Thread(target=_serve_winrm, daemon=True)
    t2.start()
    wrm_res = probe_winrm_live("127.0.0.1", port=wrm_port, timeout=2.0)
    t2.join(timeout=2.0)
    assert wrm_res["reachable"] is True and wrm_res["basic_auth"] is True


def test_scope_allowlist_profiles_checkpoints_triage_and_signed_packages(tmp_path: Path) -> None:
    prof = load_assessment_profile("internal_standard")
    assert prof.get("assessment_mode") == "auth"
    assert 445 in (prof.get("ports") or [])

    permitted, blocked = enforce_scope_allowlist(
        ["10.10.0.5", "10.10.0.10", "192.168.1.50"],
        allowlist_cidrs=["10.10.0.0/24"],
        denylist_cidrs=["10.10.0.10/32"],
    )
    assert permitted == ["10.10.0.5"]
    assert len(blocked) == 2

    ck = TirnetCheckpointManager(tmp_path / "ckpt.json")
    ck.mark_completed(["10.10.0.5"])
    ck2 = TirnetCheckpointManager(tmp_path / "ckpt.json")
    assert "10.10.0.5" in ck2.completed_set()

    curr = [
        Finding(check_id="TIRNET-SMB-001", title="SMB Signing", category="SMB", status=FindingStatus.FAIL, severity=Severity.HIGH, confidence=Confidence.HIGH, affected_asset="srv01", summary="x", evidence={}),
        Finding(check_id="TIRNET-TLS-001", title="TLS 1.0", category="TLS", status=FindingStatus.FAIL, severity=Severity.MEDIUM, confidence=Confidence.HIGH, affected_asset="srv02", summary="y", evidence={}),
    ]
    triage_file = tmp_path / "triage.json"
    triage_file.write_text(json.dumps({"decisions": [{"check_id": "TIRNET-TLS-001", "affected_asset": "srv02", "decision": "false_positive", "reason": "Compensating mTLS proxy"}]}), encoding="utf-8")
    curr, stats = apply_triage_decisions(curr, triage_file)
    assert stats["suppressed_false_positive"] == 1
    assert curr[1].status == FindingStatus.OBSERVATION

    prev_file = tmp_path / "prev.json"
    prev_file.write_text(json.dumps({"findings": [
        {"finding_id": "TIRNET-SMB-001", "asset_details": "srv01", "status": "Fail"},
        {"finding_id": "TIRAD-LDAP-002", "asset_details": "dc01", "status": "Fail"},
    ]}), encoding="utf-8")
    rem = compute_remediation_verification(prev_file, curr)
    assert rem is not None
    assert rem["resolved_count"] == 1 and rem["persistent_count"] == 1 and rem["new_count"] == 0

    pkg = tmp_path / "offline_baseline_2026_12.json"
    pkg_bytes = b'{"version":"2026.12","rules":[]}'
    pkg.write_bytes(pkg_bytes)
    secret = "staarken-offline-signing-key"
    man = tmp_path / "offline_baseline_2026_12.manifest.json"
    man.write_text(json.dumps({
        "sha256": hashlib.sha256(pkg_bytes).hexdigest(),
        "hmac_sha256": hmac.new(secret.encode("utf-8"), pkg_bytes, hashlib.sha256).hexdigest(),
    }), encoding="utf-8")
    ok, _ = verify_signed_offline_package(pkg, man, hmac_secret=secret)
    assert ok is True

    pkg.write_bytes(b'{"version":"2026.12","rules":["tampered"]}')
    ok_bad, _ = verify_signed_offline_package(pkg, man, hmac_secret=secret)
    assert ok_bad is False

    for doc in (
        "docs/TIRNET_TIRAD_ARCHITECTURE.md",
        "docs/TIRNET_TIRAD_USER_GUIDE.md",
        "docs/TIRNET_TIRAD_ACCEPTANCE_MATRIX.md",
    ):
        assert Path(doc).exists(), f"Missing deliverable doc: {doc}"
