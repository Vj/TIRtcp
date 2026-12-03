from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Dict, Optional

ADSI_READONLY_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$rootDse = [ADSI]'LDAP://RootDSE'
$defaultNc = [string]$rootDse.defaultNamingContext
$configNc  = [string]$rootDse.configurationNamingContext
$dnsHost   = [string]$rootDse.dnsHostName
if (-not $defaultNc) { exit 2 }

$domainEntry = [ADSI]("LDAP://$defaultNc")
$minLen = if ($domainEntry.minPwdLength.Count -gt 0) { [int]$domainEntry.minPwdLength[0] } else { 0 }
$lockout = if ($domainEntry.lockoutThreshold.Count -gt 0) { [int]$domainEntry.lockoutThreshold[0] } else { 0 }

$userSearcher = New-Object System.DirectoryServices.DirectorySearcher($domainEntry)
$userSearcher.PageSize = 500
$userSearcher.Filter = '(&(objectCategory=person)(objectClass=user))'
[void]$userSearcher.PropertiesToLoad.AddRange(@('samaccountname','useraccountcontrol','serviceprincipalname','admincount','msds-supportedencryptiontypes'))
$users = @()
foreach ($r in $userSearcher.FindAll()) {
    $uac = if ($r.Properties['useraccountcontrol'].Count -gt 0) { [int]$r.Properties['useraccountcontrol'][0] } else { 0 }
    $users += [PSCustomObject]@{
        sam_account_name           = [string]$r.Properties['samaccountname'][0]
        enabled                    = (-not [bool]($uac -band 2))
        user_account_control       = $uac
        service_principal_names    = @($r.Properties['serviceprincipalname'] | ForEach-Object { [string]$_ })
        admin_count                = if ($r.Properties['admincount'].Count -gt 0) { [int]$r.Properties['admincount'][0] } else { 0 }
        supported_encryption_types = if ($r.Properties['msds-supportedencryptiontypes'].Count -gt 0) { [int]$r.Properties['msds-supportedencryptiontypes'][0] } else { 0 }
    }
}

$tplBase = [ADSI]("LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNc")
$templates = @()
if ($tplBase.Path) {
    $tplSearcher = New-Object System.DirectoryServices.DirectorySearcher($tplBase)
    $tplSearcher.Filter = '(objectClass=pKICertificateTemplate)'
    [void]$tplSearcher.PropertiesToLoad.AddRange(@('cn','mspki-certificate-name-flag','mspki-enrollment-flag','pkiextendedkeyusage','mspki-ra-signature'))
    foreach ($t in $tplSearcher.FindAll()) {
        $templates += [PSCustomObject]@{
            name                           = [string]$t.Properties['cn'][0]
            certificate_name_flag          = if ($t.Properties['mspki-certificate-name-flag'].Count -gt 0) { [int]$t.Properties['mspki-certificate-name-flag'][0] } else { 0 }
            enrollment_flag                = if ($t.Properties['mspki-enrollment-flag'].Count -gt 0) { [int]$t.Properties['mspki-enrollment-flag'][0] } else { 0 }
            authorized_signatures_required = if ($t.Properties['mspki-ra-signature'].Count -gt 0) { [int]$t.Properties['mspki-ra-signature'][0] } else { 0 }
            ekus                           = @($t.Properties['pkiextendedkeyusage'] | ForEach-Object { [string]$_ })
        }
    }
}

[PSCustomObject]@{
    domain          = $defaultNc -replace 'DC=','' -replace ',','.'
    domain_controllers = @($dnsHost)
    password_policy = [PSCustomObject]@{ min_length = $minLen; lockout_threshold = $lockout }
    users           = $users
    adcs            = [PSCustomObject]@{ certificate_templates = $templates; certificate_authorities = @() }
} | ConvertTo-Json -Depth 6
"""


def build_adsi_readonly_script() -> str:
    """Return the read-only Windows .NET ADSI query script (requires zero RSAT modules)."""
    return ADSI_READONLY_SCRIPT


def collect_live_ad_via_adsi(timeout: int = 25) -> Optional[Dict[str, Any]]:
    """Query the current Windows AD domain safely via .NET ADSI (read-only, zero credential extraction)."""
    if os.name != "nt":
        return None
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", ADSI_READONLY_SCRIPT],
            text=True,
            timeout=timeout,
            stderr=subprocess.DEVNULL,
        )
        if not out.strip():
            return None
        parsed = json.loads(out)
        return parsed if isinstance(parsed, dict) else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
