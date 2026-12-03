from __future__ import annotations

import json
from pathlib import Path

from analyzer.core.schema import FindingStatus, Severity
from analyzer.modules.tirad.adcs_audit import audit_adcs_posture
from analyzer.modules.tirad.controller import run_tirad_assessment
from analyzer.modules.tirad.gpo_sysvol_audit import audit_gpo_and_sysvol
from analyzer.modules.tirad.live_ad_collector import build_adsi_readonly_script
from analyzer.modules.tirnet.compliance_and_scoring import enrich_findings_with_compliance


def test_adcs_detects_esc1_to_esc8_and_passes_hardened_templates() -> None:
    vuln_ad = {
        "domain": "corp.local",
        "adcs": {
            "certificate_templates": [
                {
                    "name": "CorpWebUserESC1",
                    "enabled": True,
                    "certificate_name_flag": 0x00000001,
                    "enrollment_flag": 0,
                    "authorized_signatures_required": 0,
                    "ekus": ["1.3.6.1.5.5.7.3.2"],
                    "enrollment_principals": ["CORP\\Domain Users"],
                },
                {
                    "name": "LegacyAnyPurposeESC2",
                    "enabled": True,
                    "certificate_name_flag": 0,
                    "enrollment_flag": 0,
                    "ekus": ["2.5.29.37.0"],
                    "enrollment_principals": ["Authenticated Users"],
                    "acls": [{"principal": "Domain Users", "right": "WriteDACL"}],
                },
            ],
            "certificate_authorities": [
                {
                    "name": "CORP-ROOT-CA01",
                    "hostname": "ca01.corp.local",
                    "edit_flags": 0x00040000,
                    "web_enrollment_http": True,
                    "web_enrollment_epa": False,
                    "acls": [{"principal": "Authenticated Users", "right": "ManageCA"}],
                }
            ],
        },
    }

    findings = audit_adcs_posture(vuln_ad)
    enrich_findings_with_compliance(findings)
    ids = {f.check_id for f in findings}
    assert {"TIRAD-ADCS-001", "TIRAD-ADCS-002", "TIRAD-ADCS-003", "TIRAD-ADCS-004", "TIRAD-ADCS-005"}.issubset(ids)
    assert any(f.severity == Severity.CRITICAL for f in findings)
    assert "iso_27001_2022" in findings[0].evidence["compliance_frameworks"]

    # Hardened ADCS template must produce VERIFIED_PASS (zero false positives)
    safe_ad = {
        "domain": "corp.local",
        "adcs": {
            "certificate_templates": [
                {
                    "name": "HardenedUserAuth",
                    "enabled": True,
                    "certificate_name_flag": 0,
                    "enrollment_flag": 0x00000002,
                    "ekus": ["1.3.6.1.5.5.7.3.2"],
                    "enrollment_principals": ["CORP\\PKI Admins"],
                }
            ],
            "certificate_authorities": [
                {"name": "CORP-CA", "edit_flags": 0, "web_enrollment_http": False, "web_enrollment_epa": True}
            ],
        },
    }
    safe_findings = audit_adcs_posture(safe_ad)
    assert len(safe_findings) == 1 and safe_findings[0].status == FindingStatus.VERIFIED_PASS


def test_gpo_sysvol_utf16_gpttmpl_and_gpp_cpassword_redaction(tmp_path: Path) -> None:
    sysvol = tmp_path / "SYSVOL" / "corp.local" / "Policies" / "{31B2F340-016D-11D2-945F-00C04FB984F9}"
    inf_dir = sysvol / "MACHINE" / "Microsoft" / "Windows NT" / "SecEdit"
    xml_dir = sysvol / "MACHINE" / "Preferences" / "Groups"
    inf_dir.mkdir(parents=True)
    xml_dir.mkdir(parents=True)

    # Real Windows GptTmpl.inf files are UTF-16LE with BOM
    inf_content = (
        "[System Access]\r\n"
        "MinimumPasswordLength = 8\r\n"
        "LockoutBadCount = 0\r\n"
        "ClearTextPassword = 1\r\n"
        "[Registry Values]\r\n"
        "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,2\r\n"
        "MACHINE\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\RequireSecuritySignature=4,0\r\n"
        "MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,1\r\n"
    )
    (inf_dir / "GptTmpl.inf").write_bytes(inf_content.encode("utf-16"))

    # Legacy MS14-025 Groups.xml with cpassword (secret must be redacted from evidence)
    dummy_cpass = "j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwqoHMs"
    (xml_dir / "Groups.xml").write_text(
        f'<Groups><User name="LocalAdmin"><Properties userName="svc_gpp_admin" cpassword="{dummy_cpass}"/></User></Groups>',
        encoding="utf-8",
    )

    findings = audit_gpo_and_sysvol({"domain": "corp.local"}, sysvol_dir=sysvol)
    enrich_findings_with_compliance(findings)
    ids = {f.check_id for f in findings}
    assert "TIRAD-GPO-001" in ids
    assert "TIRAD-GPO-002" in ids
    assert dummy_cpass not in json.dumps([f.evidence for f in findings])
    assert "cis_win_server" in findings[0].evidence["compliance_frameworks"]


def test_tirad_controller_and_readonly_adsi_script_integration(tmp_path: Path) -> None:
    ad_file = tmp_path / "ad.json"
    ad_file.write_text(json.dumps({
        "domain": "corp.local",
        "adcs": {
            "certificate_templates": [{
                "name": "ESC1Demo",
                "certificate_name_flag": 1,
                "ekus": ["1.3.6.1.5.5.7.3.2"],
                "enrollment_principals": ["Domain Users"],
            }]
        },
        "gpo_inf_files": [{"name": "DefaultDomain", "content": "MinimumPasswordLength = 14\nLockoutBadCount = 5\n"}],
    }), encoding="utf-8")

    _, findings = run_tirad_assessment(offline_bundle_path=ad_file, assessment_mode="auth")
    ids = {f.check_id for f in findings}
    assert "TIRAD-ADCS-001" in ids
    assert "TIRAD-GPO-001" in ids

    adsi_ps = build_adsi_readonly_script()
    assert "DirectorySearcher" in adsi_ps
    assert "pKICertificateTemplate" in adsi_ps
