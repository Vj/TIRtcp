from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from analyzer.core.schema import FindingStatus
from analyzer.modules.tirad.adcs_advanced_audit import audit_advanced_adcs_posture
from analyzer.modules.tirad.entra_hybrid_audit import audit_entra_hybrid_posture
from analyzer.modules.tirad.identity_lifecycle_audit import audit_identity_lifecycle
from analyzer.modules.tirnet.db_middleware_audit import audit_database_and_middleware
from analyzer.modules.tirnet.dns_security_audit import audit_advanced_dns_security
from analyzer.modules.tirnet.integrated_runner import run_integrated_tirnet_tirad
from analyzer.modules.tirnet.network_segmentation_audit import audit_network_segmentation
from analyzer.modules.tirnet.remote_mgmt_audit import audit_remote_management_security
from analyzer.modules.tirnet.windows_endpoint_baseline import audit_windows_endpoint_baseline


def test_m26_entra_hybrid_positive_and_hardened() -> None:
    vuln = audit_entra_hybrid_posture({
        "domain": "corp.local",
        "entra_hybrid": {
            "tenant_domain": "corp.onmicrosoft.com",
            "seamless_sso": {"enabled": True, "kerberos_key_age_days": 190, "password_hash_sync_without_mfa": True},
            "ad_connect": {"sync_account": "MSOL_a1b2c3", "has_domain_admin": True, "server_tier0_hardened": False},
            "conditional_access": {"legacy_auth_allowed": True, "privileged_mfa_enforced": False},
            "service_principals": [{"display_name": "LegacySyncApp", "permissions": ["Directory.ReadWrite.All"], "max_secret_age_days": 500}],
        },
    })
    ids = {f.check_id for f in vuln if f.status == FindingStatus.FAIL}
    assert {"TIRAD-ENTRA-001", "TIRAD-ENTRA-002", "TIRAD-ENTRA-003", "TIRAD-ENTRA-004"}.issubset(ids)

    clean = audit_entra_hybrid_posture({
        "domain": "corp.local",
        "entra_hybrid": {
            "tenant_domain": "corp.onmicrosoft.com",
            "seamless_sso": {"enabled": True, "kerberos_key_age_days": 10, "password_hash_sync_without_mfa": False},
            "ad_connect": {"sync_account": "MSOL_a1b2c3", "has_domain_admin": False, "server_tier0_hardened": True},
            "conditional_access": {"legacy_auth_allowed": False, "privileged_mfa_enforced": True, "enabled_policy_count": 5},
            "service_principals": [{"display_name": "ReaderApp", "permissions": ["User.Read"], "max_secret_age_days": 30}],
        },
    })
    assert len(clean) == 1 and clean[0].status == FindingStatus.VERIFIED_PASS


def test_m27_advanced_adcs_esc9_to_esc16_and_hygiene() -> None:
    ad_data = {
        "domain": "corp.local",
        "adcs": {
            "strong_certificate_binding_enforcement": 1,
            "certificate_templates": [
                {
                    "name": "ESC9WeakMap",
                    "enrollment_flag": 0x00080000,
                    "enrollment_principals": ["Domain Users"],
                    "issuance_policy_linked_group": "Enterprise Admins",
                    "weak_explicit_mapping": True,
                },
                {
                    "name": "ESC15SchemaV1",
                    "schema_version": 1,
                    "enrollee_supplies_subject": True,
                    "enrollment_principals": ["Authenticated Users"],
                },
            ],
            "certificate_authorities": [
                {
                    "name": "CORP-CA01",
                    "enforce_encrypt_icert_request": False,
                    "security_extension_disabled": True,
                    "signature_algorithm": "sha1RSA",
                    "key_size_bits": 1024,
                    "audit_filter_enabled": False,
                }
            ],
        },
    }
    res = audit_advanced_adcs_posture(ad_data)
    ids = {f.check_id for f in res if f.status == FindingStatus.FAIL}
    assert {"TIRAD-ADCS-006", "TIRAD-ADCS-007", "TIRAD-ADCS-008", "TIRAD-ADCS-009", "TIRAD-ADCS-010"}.issubset(ids)
    assert audit_advanced_adcs_posture({"domain": "corp.local"}) == []


def test_m28_identity_lifecycle_positive_and_negative() -> None:
    vuln = audit_identity_lifecycle({
        "domain": "corp.local",
        "users": [
            {"sam_account_name": "j.leaver", "enabled": True, "hr_status": "terminated", "password_never_expires": True},
            {"sam_account_name": "old.admin", "enabled": True, "admin_count": 1, "in_privileged_group": False},
        ],
        "service_accounts": [
            {"sam_account_name": "svc_legacy", "enabled": True, "is_gmsa": False, "owner_missing": True, "password_age_days": 400},
        ],
        "identity_lifecycle": {"standing_priv_without_pam": True, "last_access_review_days": 240},
    })
    ids = {f.check_id for f in vuln if f.status == FindingStatus.FAIL}
    assert {"TIRAD-LIFE-001", "TIRAD-LIFE-002", "TIRAD-LIFE-003", "TIRAD-LIFE-004"}.issubset(ids)

    clean = audit_identity_lifecycle({
        "domain": "corp.local",
        "users": [{"sam_account_name": "alice", "enabled": True, "hr_status": "active", "password_age_days": 30}],
        "service_accounts": [{"sam_account_name": "gmsa_sql$", "enabled": True, "is_gmsa": True}],
        "identity_lifecycle": {"standing_priv_without_pam": False, "last_access_review_days": 30},
    })
    assert len(clean) == 1 and clean[0].status == FindingStatus.VERIFIED_PASS


def test_m29_windows_endpoint_baseline_positive_and_clean() -> None:
    vuln = audit_windows_endpoint_baseline([
        {
            "hostname": "DC01",
            "is_dc": True,
            "lsass_ppl": False,
            "credential_guard": False,
            "wdigest_enabled": True,
            "cached_logons_count": 10,
            "defender_tamper_protection": False,
            "asr_enabled": False,
            "bitlocker_enabled": False,
            "applocker_enforced": False,
            "wdac_enforced": False,
            "ps_scriptblock_logging": False,
            "amsi_enabled": False,
            "command_line_auditing": False,
            "spooler_running": True,
        }
    ])
    ids = {f.check_id for f in vuln if f.status == FindingStatus.FAIL}
    assert {"TIRNET-WIN-001", "TIRNET-WIN-002", "TIRNET-WIN-003", "TIRNET-WIN-004"}.issubset(ids)

    clean = audit_windows_endpoint_baseline([
        {
            "hostname": "WS01",
            "lsass_ppl": True,
            "credential_guard": True,
            "wdigest_enabled": False,
            "cached_logons_count": 1,
            "defender_tamper_protection": True,
            "asr_enabled": True,
            "bitlocker_enabled": True,
            "laps_enabled": True,
            "wdac_enforced": True,
            "ps_scriptblock_logging": True,
            "amsi_enabled": True,
            "command_line_auditing": True,
        }
    ])
    assert len(clean) == 1 and clean[0].status == FindingStatus.VERIFIED_PASS


def test_m30_network_segmentation_positive_and_clean() -> None:
    assets = [
        {"ip": "10.20.0.15", "hostname": "ws-01", "zone": "workstation", "open_ports": [135, 445, 3389]},
    ]
    seg_data = {
        "cross_zone_paths": [{"source_zone": "workstation", "dest_zone": "tier0", "allowed_ports": [445, 389]}],
        "east_west_unrestricted": True,
        "firewall_rules": [{"source": "Any", "destination": "Any", "port": "*", "action": "allow"}],
    }
    vuln = audit_network_segmentation(assets, seg_data)
    ids = {f.check_id for f in vuln if f.status == FindingStatus.FAIL}
    assert {"TIRNET-SEG-001", "TIRNET-SEG-002", "TIRNET-SEG-003"}.issubset(ids)

    clean = audit_network_segmentation(
        [{"ip": "10.20.0.15", "hostname": "ws-01", "zone": "workstation", "open_ports": []}],
        {"cross_zone_paths": [{"source_zone": "paw", "dest_zone": "tier0", "allowed_ports": [3389]}], "east_west_unrestricted": False, "firewall_rules": []},
    )
    assert len(clean) == 1 and clean[0].status == FindingStatus.VERIFIED_PASS


def test_m31_dns_m32_rmgmt_m33_db_middleware() -> None:
    dns_vuln = audit_advanced_dns_security([
        {
            "hostname": "dc01.corp.local",
            "dnssec_enabled": False,
            "dynamic_updates": "nonsecure_and_secure",
            "adidns_wildcard_create_allowed": True,
            "llmnr_enabled": True,
            "nbtns_enabled": True,
            "dnsadmins_non_tier0": True,
            "rrl_enabled": False,
            "dns_logging_enabled": False,
        }
    ])
    assert {"TIRNET-DNS-001", "TIRNET-DNS-002", "TIRNET-DNS-003", "TIRNET-DNS-004"}.issubset({f.check_id for f in dns_vuln})

    rm_vuln = audit_remote_management_security([
        {
            "hostname": "srv-app01",
            "winrm_credssp_enabled": True,
            "winrm_trusted_hosts": "*",
            "winrm_cbt_hardening": False,
            "ps_remoting_unrestricted": True,
            "jea_configured": False,
            "dcom_auth_level_hardened": False,
            "rdp_security_layer": "rdp",
            "rdp_restricted_admin_enabled": False,
            "rdp_remote_credential_guard": False,
            "rdp_idle_timeout_minutes": 0,
            "openssh_password_auth_enabled": True,
            "openssh_admin_keys_weak_acl": True,
        }
    ])
    assert {"TIRNET-RMGMT-001", "TIRNET-RMGMT-002", "TIRNET-RMGMT-003", "TIRNET-RMGMT-004"}.issubset({f.check_id for f in rm_vuln})

    db_vuln = audit_database_and_middleware([
        {"engine": "mssql", "hostname": "sql01", "port": 1433, "tls_required": False, "xp_cmdshell_enabled": True, "audit_logging_enabled": False, "tde_enabled": False},
        {"engine": "redis", "hostname": "cache01", "port": 6379, "requirepass_set": False, "tls_required": False},
        {"engine": "tomcat", "hostname": "web01", "port": 8080, "admin_console_exposed": True, "tls_required": False},
    ])
    assert {"TIRNET-DB-001", "TIRNET-DB-002", "TIRNET-DB-003", "TIRNET-MW-001"}.issubset({f.check_id for f in db_vuln})


def test_v430_integrated_runner_and_cli_m26_to_m33(tmp_path: Path) -> None:
    ad_bundle = tmp_path / "ad_v430.json"
    ad_bundle.write_text(json.dumps({
        "domain": "corp.local",
        "entra_hybrid": {
            "tenant_domain": "corp.onmicrosoft.com",
            "conditional_access": {"legacy_auth_allowed": True, "privileged_mfa_enforced": False},
        },
        "adcs": {
            "certificate_authorities": [{"name": "CORP-CA", "enforce_encrypt_icert_request": False}],
        },
        "users": [{"sam_account_name": "leaver1", "enabled": True, "offboarded": True}],
    }), encoding="utf-8")

    net_snap = tmp_path / "net_v430.json"
    net_snap.write_text(json.dumps({
        "assets": [{"ip": "10.10.0.50", "hostname": "ws50", "zone": "workstation", "open_ports": [135, 445]}],
        "endpoint_baselines": [{"hostname": "ws50", "lsass_ppl": False, "laps_enabled": False}],
        "dns_security": [{"hostname": "dc01", "llmnr_enabled": True, "dnssec_enabled": False}],
        "remote_management": [{"hostname": "srv01", "winrm_trusted_hosts": "*", "dcom_auth_level_hardened": False}],
        "databases_middleware": [{"engine": "redis", "hostname": "redis01", "port": 6379, "requirepass_set": False}],
    }), encoding="utf-8")

    artifacts, findings = run_integrated_tirnet_tirad(
        engagement_id="ENG-V430-E2E",
        out_dir=tmp_path / "out_e2e",
        assessment_mode="auth",
        tirad_offline_bundle=ad_bundle,
        tirnet_snapshot_json=net_snap,
    )
    check_ids = {f.check_id for f in findings}
    assert "TIRAD-ENTRA-003" in check_ids
    assert "TIRAD-ADCS-007" in check_ids
    assert "TIRAD-LIFE-001" in check_ids
    assert "TIRNET-WIN-001" in check_ids
    assert "TIRNET-SEG-002" in check_ids
    assert "TIRNET-DNS-003" in check_ids
    assert "TIRNET-RMGMT-001" in check_ids
    assert "TIRNET-DB-002" in check_ids
    assert Path(artifacts["json_report"]).exists()
    # Verify compliance map enrichment worked for new v4.3.0 check families
    entra_f = [f for f in findings if f.check_id == "TIRAD-ENTRA-003"][0]
    assert "iso_27001_2022" in (entra_f.evidence.get("compliance_frameworks") or {})

    # CLI validation with --entra-snapshot-json & --segmentation-json
    scope = tmp_path / "scope.txt"
    scope.write_text("corp.local\n", encoding="utf-8")
    entra_only = tmp_path / "entra.json"
    entra_only.write_text(json.dumps({"tenant_domain": "corp.onmicrosoft.com", "seamless_sso": {"enabled": True, "kerberos_key_age_days": 90}}), encoding="utf-8")
    seg_only = tmp_path / "seg.json"
    seg_only.write_text(json.dumps({"cross_zone_paths": [{"source_zone": "guest", "dest_zone": "tier0", "allowed_ports": [445]}]}), encoding="utf-8")

    cli_out = tmp_path / "cli_v430"
    res = subprocess.run(
        [
            sys.executable, "-m", "analyzer.tirtcp",
            "--target", str(scope),
            "--entra-snapshot-json", str(entra_only),
            "--segmentation-json", str(seg_only),
            "--engagement-id", "ENG-V430-CLI",
            "--output", str(cli_out),
        ],
        capture_output=True, text=True, timeout=60,
    )
    assert res.returncode == 0, res.stderr
    rep = json.loads((cli_out / "tirnet_tirad" / "tirnet_tirad_report.json").read_text(encoding="utf-8"))
    rep_ids = {x["finding_id"] for x in rep["findings"]}
    assert "TIRAD-ENTRA-001" in rep_ids
    assert "TIRNET-SEG-001" in rep_ids
