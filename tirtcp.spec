# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = [
    'analyzer.reporting.tirnet_tirad_report',
    'analyzer.core.credential_vault',
    'analyzer.core.finding_validator',
    'analyzer.core.evidence_intelligence',
    'analyzer.core.false_positive_manager',
    'analyzer.core.risk_scoring',
    'analyzer.core.remediation_verifier',
    'analyzer.core.policy_gate',
    'analyzer.core.workspace_seal',
    'analyzer.core.tir_database',
    'analyzer.core.enterprise_manager',
    'analyzer.core.enterprise_workflow',
    'analyzer.core.distributed_coordinator',
    'analyzer.core.product_security',
    'analyzer.modules.online_intel.threat_intel_feed',
    'analyzer.integrations.tir_web_ui',
    'analyzer.integrations.siem_exporter',
    'analyzer.integrations.ticketing_connector',
    'analyzer.modules.network_protocol.local_http_posture',
    'yaml', 'pefile', 'asn1crypto', 'dnfile',
]
hiddenimports += collect_submodules('analyzer.modules.tirnet')
hiddenimports += collect_submodules('analyzer.modules.tirad')


a = Analysis(
    ['analyzer/tirtcp.py'],
    pathex=[],
    binaries=[],
    datas=[('config', 'config')],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='tirtcp',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
