# TIRnet / TIRad Installation & Operator User Guide

## 1. Prerequisites
- Windows 10/11 or Windows Server with Python 3.14 virtual environment (.venv).
- Existing TIRtcp dependencies installed. No external binary tools are required for core protocol probes.

## 2. Mode 1 — Unauthenticated Internal Network Sweep (Read-Only)

    python -m analyzer.tirtcp --target evidence\scope.txt --tirnet-profile unauth_quick --tirnet-subnet 192.168.10.0/24 --tirnet-allowlist 192.168.10.0/24 --tirad-dc 192.168.10.10 --tirnet-resume --engagement-id ENG-NET-001 --output reports\eng_net_001

## 3. Mode 2 — Air-Gapped / Offline Active Directory & Host Assessment
Step 1: Collect read-only host and directory snapshots inside the controlled domain:

    .\scripts\collect_ad_offline.ps1 -OutDir .\evidence\ad_offline

Step 2: Analyze offline on the assessment workstation:

    python -m analyzer.tirtcp --target evidence\scope.txt --tirnet-profile airgapped_offline --tirnet-snapshot-json evidence\ad_offline\tirnet_host_snapshot.json --tirad-offline-bundle evidence\ad_offline\ad_snapshot.json --engagement-id ENG-AD-001 --output reports\eng_ad_001

## 4. Outputs Generated (<output>/tirnet_tirad/)
- tirnet_tirad_executive.html & .pdf (Management Executive Report + 0-100 security score)
- tirnet_tirad_technical.html & .pdf (16-field Technical Report + offline AD Attack-Path SVG)
- tirnet_tirad_report.json & tirnet_tirad_findings.csv
