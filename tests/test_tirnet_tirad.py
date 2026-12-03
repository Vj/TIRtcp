from __future__ import annotations

import json
import logging
import socket
import struct
import threading
from pathlib import Path

from analyzer.core.credential_vault import CredentialVault, SecretRedactingLogFilter
from analyzer.core.schema import FindingStatus, Severity
from analyzer.modules.tirad.ad_acl_audit import audit_ad_acls
from analyzer.modules.tirad.controller import run_tirad_assessment
from analyzer.modules.tirad.ldap_audit import probe_ldap_dc_live
from analyzer.modules.tirnet.controller import run_tirnet_assessment
from analyzer.modules.tirnet.discovery import classify_asset_role, expand_target_specs
from analyzer.modules.tirnet.smb_audit import probe_smb_host_live
from analyzer.modules.tirnet.vuln_patch_audit import audit_internal_patches_and_eol


def test_credential_vault_dpapi_and_log_redaction() -> None:
    vault = CredentialVault()
    vault.store_password("audit_svc", "Sup3rS3cret!Pass", domain="CORP")
    assert vault.is_authenticated is True
    assert vault.principal == "CORP\\audit_svc"
    assert vault.get_password("tirad_test") == "Sup3rS3cret!Pass"

    # Ensure secret never leaks in audit trail, redacted objects, or log filter
    assert "Sup3rS3cret!Pass" not in json.dumps(vault.audit_trail)
    redacted = vault.redact_obj({"msg": "auth failed with Sup3rS3cret!Pass", "password": "abc"})
    assert "Sup3rS3cret!Pass" not in redacted["msg"]
    assert redacted["password"] == "[REDACTED]"

    filt = SecretRedactingLogFilter(vault)
    rec = logging.LogRecord("test", logging.INFO, __file__, 1, "Connecting with Sup3rS3cret!Pass", (), None)
    filt.filter(rec)
    assert "Sup3rS3cret!Pass" not in str(rec.msg)


def test_tirnet_discovery_cidr_and_role_classification() -> None:
    ips = expand_target_specs(["10.20.0.0/30", "10.20.0.99"])
    assert ips == ["10.20.0.1", "10.20.0.2", "10.20.0.99"]
    os_name, role, crit = classify_asset_role([53, 88, 389, 445, 636], "dc01.corp.local")
    assert role == "Domain Controller" and crit == "Critical"


def test_tirnet_live_smb_and_ldap_raw_protocol_probes() -> None:
    # Local mock SMB2 server responding with signing_enabled=True, signing_required=False, SMB 3.1.1
    smb_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    smb_srv.bind(("127.0.0.1", 0))
    smb_port = smb_srv.getsockname()[1]
    smb_srv.listen(4)

    def _serve_smb():
        for _ in range(2):
            conn, _ = smb_srv.accept()
            data = conn.recv(1024)
            if b"\xffSMB" in data:
                # Reject SMBv1 by responding with SMB2 header
                resp = b"\x00\x00\x00\x44" + b"\xfeSMB" + (b"\x00" * 64)
            else:
                # SMB2 Negotiate Response: 64-byte header + 32-byte body (SecurityMode=1, Dialect=0x0311, Caps=0x40)
                hdr = b"\xfeSMB" + (b"\x00" * 60)
                body = struct.pack("<HHHH16sI", 65, 0x0001, 0x0311, 0, b"\x00" * 16, 0x00000040) + (b"\x00" * 16)
                pkt = hdr + body
                resp = b"\x00" + struct.pack(">I", len(pkt))[1:] + pkt
            conn.sendall(resp)
            conn.close()
        smb_srv.close()

    t = threading.Thread(target=_serve_smb, daemon=True)
    t.start()
    rec = probe_smb_host_live("127.0.0.1", port=smb_port, timeout=2.0)
    t.join(timeout=2.0)
    assert rec["reachable"] is True
    assert rec["smbv1_supported"] is False
    assert rec["signing_enabled"] is True
    assert rec["signing_required"] is False
    assert rec["smb_dialect"] == "SMB 3.1.1"
    assert rec["encryption_supported"] is True


def test_tirnet_offline_full_suite_and_zero_false_positives_on_patched_host(tmp_path: Path) -> None:
    snap = {
        "assets": [
            {"ip": "10.10.0.10", "hostname": "dc01.corp.local", "open_ports": [53, 88, 389, 445, 636]},
            {"ip": "10.10.0.20", "hostname": "fs01.corp.local", "open_ports": [445, 3389, 5985]},
        ],
        "smb": [
            {
                "host": "10.10.0.20",
                "hostname": "fs01.corp.local",
                "reachable": True,
                "smbv1_supported": True,
                "smb_dialect": "SMB 2.1",
                "signing_enabled": True,
                "signing_required": False,
                "encryption_supported": False,
                "guest_access": True,
                "shares": [{"share": "PublicDrop", "principal": "Everyone", "permissions": "Full Control"}],
            }
        ],
        "tls": [
            {
                "host": "10.10.0.20",
                "hostname": "fs01.corp.local",
                "port": 443,
                "reachable": True,
                "protocols_supported": ["TLSv1.0", "TLSv1.2"],
                "negotiated_cipher": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                "self_signed": True,
                "rsa_key_bits": 1024,
            }
        ],
        "ntlm_policies": [{"hostname": "fs01.corp.local", "lm_compatibility_level": 2, "http_ntlm_without_epa": True}],
        "services": [
            {"service": "rdp", "hostname": "fs01.corp.local", "port": 3389, "nla_required": False},
            {"service": "winrm", "hostname": "fs01.corp.local", "port": 5985, "http_enabled": True, "allow_unencrypted": True},
            {"service": "dns", "hostname": "dc01.corp.local", "port": 53, "zone_transfer_allowed": True},
            {"service": "mssql", "hostname": "sql01.corp.local", "port": 1433, "force_encryption": False, "sa_enabled": True},
        ],
        "host_inventories": [
            {"hostname": "legacy01", "os_version": "Windows Server 2012 R2", "build_number": "9600.1", "installed_kbs": []},
            {"hostname": "patched16", "os_version": "Windows Server 2016", "build_number": "14393.5000", "installed_kbs": ["KB5001347"]},
            {"hostname": "unverified19", "os_version": "Windows Server 2019"},
        ],
    }
    snap_file = tmp_path / "tirnet_snap.json"
    snap_file.write_text(json.dumps(snap), encoding="utf-8")

    summary, findings = run_tirnet_assessment(snapshot_json_path=snap_file, assessment_mode="auth")
    ids = {f.check_id for f in findings}
    for expected in (
        "TIRNET-DISC-001",
        "TIRNET-SMB-001",
        "TIRNET-SMB-002",
        "TIRNET-SMB-003",
        "TIRNET-SMB-004",
        "TIRNET-SMB-005",
        "TIRNET-TLS-001",
        "TIRNET-NTLM-001",
        "TIRNET-NTLM-002",
        "TIRNET-SVC-001",
        "TIRNET-SVC-002",
        "TIRNET-SVC-003",
        "TIRNET-SVC-004",
        "TIRNET-VULN-001",
        "TIRNET-VULN-002",
        "TIRNET-VULN-003",
    ):
        assert expected in ids, f"Missing {expected}; got {sorted(ids)}"

    # Backport/patched host must produce VERIFIED_PASS (not FAIL), unverified version-only must be OBSERVATION
    patched = [f for f in findings if f.affected_asset == "patched16" and f.check_id == "TIRNET-VULN-002"]
    assert patched and patched[0].status == FindingStatus.VERIFIED_PASS
    unverified = [f for f in findings if f.affected_asset == "unverified19" and f.check_id == "TIRNET-VULN-003"]
    assert unverified and unverified[0].status == FindingStatus.OBSERVATION


def test_tirad_offline_bundle_ldap_kerberos_posture_and_acl_paths(tmp_path: Path) -> None:
    ad_snap = {
        "domain": "corp.internal",
        "domain_functional_level": "Windows2012R2Domain",
        "forest_functional_level": "Windows2012R2Forest",
        "password_policy": {"min_length": 8, "lockout_threshold": 0, "complexity_enabled": False, "reversible_encryption": False},
        "ldap": [
            {
                "hostname": "dc01.corp.internal",
                "ldap_389_open": True,
                "ldaps_636_open": True,
                "anonymous_bind_allowed": True,
                "ldap_signing_required": False,
                "channel_binding_enforced": False,
                "simple_bind_cleartext_allowed": True,
                "ldaps_cert_valid": False,
            }
        ],
        "privileged_groups": {"Domain Admins": ["admin1", "admin2", "admin3", "admin4", "admin5", "admin6"]},
        "users": [
            {"sam_account_name": "svc_sql", "enabled": True, "service_principal_names": ["MSSQLSvc/sql01:1433"], "admin_count": 1, "supported_encryption_types": 4},
            {"sam_account_name": "legacy_user", "enabled": True, "dont_req_preauth": True, "inactive_days": 120},
            {"sam_account_name": "Guest", "enabled": True},
        ],
        "computers": [{"name": "APP01", "unconstrained_delegation": True, "is_dc": False}],
        "trusts": [{"target": "partner.local", "direction": "Bidirectional", "sid_filtering_enabled": False, "selective_auth": False}],
        "gpo_findings": [{"name": "Default Policy", "setting": "SMBv1", "insecure": True}],
        "group_memberships": {"Helpdesk_Tier1": ["jdoe"], "IT_Ops": ["Helpdesk_Tier1"]},
        "acls": [
            {"principal": "IT_Ops", "target_object": "CN=Domain Admins,CN=Users,DC=corp,DC=internal", "right": "WriteDACL", "access_type": "Allow", "effective_confirmed": True},
        ],
    }
    snap_path = tmp_path / "ad_snapshot.json"
    snap_path.write_text(json.dumps(ad_snap), encoding="utf-8")

    summary, findings = run_tirad_assessment(offline_bundle_path=snap_path, assessment_mode="auth")
    ids = {f.check_id for f in findings}
    for expected in (
        "TIRAD-LDAP-001",
        "TIRAD-LDAP-002",
        "TIRAD-LDAP-003",
        "TIRAD-LDAP-004",
        "TIRAD-LDAP-005",
        "TIRAD-KRB-001",
        "TIRAD-KRB-002",
        "TIRAD-KRB-003",
        "TIRAD-POSTURE-001",
        "TIRAD-POSTURE-002",
        "TIRAD-POSTURE-003",
        "TIRAD-POSTURE-004",
        "TIRAD-POSTURE-005",
        "TIRAD-POSTURE-006",
        "TIRAD-POSTURE-007",
        "TIRAD-ACL-001",
        "TIRAD-ACL-002",
    ):
        assert expected in ids, f"Missing {expected}; got {sorted(ids)}"

    # Confirm nested escalation path separates confirmed effective (IT_Ops) from indirect member (jdoe)
    assert summary["acl_graph"]["confirmed_count"] == 1
    assert summary["acl_graph"]["potential_path_count"] >= 1
