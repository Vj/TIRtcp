from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.export_audit_evidence import export_audit_evidence_bundle
from scripts.package_offline_update import (
    apply_verified_offline_package,
    create_signed_offline_package,
)


def test_signed_offline_update_packager_and_tamper_rejection(tmp_path: Path) -> None:
    src = tmp_path / "offline_vulns_2026_12.json"
    src.write_text(json.dumps({"version": "2026.12", "advisories": ["CVE-2026-0001"]}), encoding="utf-8")

    pkg, man = create_signed_offline_package(src, tmp_path / "out", version="3.6.0", hmac_secret="lab-key-123")
    assert pkg.exists() and man.exists()

    target_cfg = tmp_path / "airgapped_config"
    ok, msg = apply_verified_offline_package(pkg, man, target_cfg, hmac_secret="lab-key-123")
    assert ok is True, msg
    assert (target_cfg / src.name).exists()

    # Wrong key or tampered payload must be rejected
    ok_wrong_key, _ = apply_verified_offline_package(pkg, man, target_cfg, hmac_secret="wrong-key")
    assert ok_wrong_key is False

    pkg.write_text('{"tampered": true}', encoding="utf-8")
    ok_tampered, _ = apply_verified_offline_package(pkg, man, target_cfg, hmac_secret="lab-key-123")
    assert ok_tampered is False


def test_audit_evidence_exporter_manifest_and_secret_guard(tmp_path: Path) -> None:
    rep_dir = tmp_path / "eng_reports"
    rep_dir.mkdir()
    (rep_dir / "tirnet_tirad_report.json").write_text(
        json.dumps({"engagement_id": "ENG-AUDIT-01", "password": "[REDACTED]", "findings": []}),
        encoding="utf-8",
    )
    (rep_dir / "tirnet_tirad_executive.html").write_text("<html><body>Executive Report</body></html>", encoding="utf-8")

    out_zip = tmp_path / "audit_bundle.zip"
    res = export_audit_evidence_bundle("ENG-AUDIT-01", [rep_dir], out_zip, operator="vijay")
    assert Path(res["bundle_zip"]).exists()
    assert Path(res["sha256_file"]).exists()
    assert res["artifact_count"] == 2

    with zipfile.ZipFile(out_zip, "r") as zf:
        assert "CHAIN_OF_CUSTODY.json" in zf.namelist()
        coc = json.loads(zf.read("CHAIN_OF_CUSTODY.json").decode("utf-8"))
        assert coc["engagement_id"] == "ENG-AUDIT-01"
        assert len(coc["artifacts"]) == 2

    # Unredacted private key must trigger secret-leak guardrail
    dirty_dir = tmp_path / "dirty_reports"
    dirty_dir.mkdir()
    (dirty_dir / "leak.txt").write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unredacted secret"):
        export_audit_evidence_bundle("ENG-LEAK", [dirty_dir], tmp_path / "blocked.zip")
