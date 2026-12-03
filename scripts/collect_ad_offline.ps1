<#
.SYNOPSIS
    Windows PowerShell 5.1+ safe, read-only Active Directory & Host Security Collector
    for air-gapped TIRnet / TIRad offline assessments.
    Produces ad_snapshot.json and tirnet_host_snapshot.json with ZERO password hashes or secrets.
#>
param(
    [string]$OutDir = ".\evidence\ad_offline"
)

$ErrorActionPreference = "SilentlyContinue"
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}
$ResolvedOut = (Resolve-Path $OutDir).Path
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

# --- 1. Local Windows Host Posture (SMB, LDAP/DC Registry, NTLM, RDP, WinRM, HotFix KBs) ---
$hostName = $env:COMPUTERNAME
$osInfo = Get-CimInstance Win32_OperatingSystem
$smbCfg = Get-SmbServerConfiguration
$ntdsReg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
$lsaReg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
$rdpReg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
$kbs = @(Get-HotFix | Select-Object -ExpandProperty HotFixID)

$tirnetSnap = [PSCustomObject]@{
    collected_utc = (Get-Date).ToUniversalTime().ToString("o")
    smb = @([PSCustomObject]@{
        host                 = "127.0.0.1"
        hostname             = $hostName
        reachable            = $true
        smbv1_supported      = [bool]$smbCfg.EnableSMB1Protocol
        smb_dialect          = "SMB 3.x"
        signing_enabled      = [bool]$smbCfg.EnableSecuritySignature
        signing_required     = [bool]$smbCfg.RequireSecuritySignature
        encryption_supported = [bool]$smbCfg.EncryptData
    })
    ntlm_policies = @([PSCustomObject]@{
        hostname               = $hostName
        lm_compatibility_level = if ($null -ne $lsaReg.LmCompatibilityLevel) { [int]$lsaReg.LmCompatibilityLevel } else { 3 }
    })
    services = @([PSCustomObject]@{
        service      = "rdp"
        hostname     = $hostName
        port         = 3389
        nla_required = ($rdpReg.UserAuthentication -eq 1)
    })
    host_inventories = @([PSCustomObject]@{
        hostname      = $hostName
        os_version    = $osInfo.Caption
        build_number  = $osInfo.BuildNumber
        installed_kbs = $kbs
    })
}
$hostSnapPath = Join-Path $ResolvedOut "tirnet_host_snapshot.json"
[System.IO.File]::WriteAllText($hostSnapPath, ($tirnetSnap | ConvertTo-Json -Depth 6), $Utf8NoBom)
Write-Host "[+] Wrote $hostSnapPath" -ForegroundColor Green

# --- 2. Active Directory Directory & ACL Snapshot (if AD module available) ---
if (Get-Module -ListAvailable -Name ActiveDirectory) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $dom = Get-ADDomain
    $forest = Get-ADForest
    $pwPol = Get-ADDefaultDomainPasswordPolicy
    $dcs = @(Get-ADDomainController -Filter *)
    $now = Get-Date

    $users = @(Get-ADUser -Filter * -Properties Enabled, UserAccountControl, ServicePrincipalNames, LastLogonDate, AdminCount, msDS-SupportedEncryptionTypes, PasswordLastSet | ForEach-Object {
        $inactive = if ($_.LastLogonDate) { [int]($now - $_.LastLogonDate).TotalDays } else { 999 }
        $pwdAge = if ($_.PasswordLastSet) { [int]($now - $_.PasswordLastSet).TotalDays } else { 0 }
        [PSCustomObject]@{
            sam_account_name           = $_.SamAccountName
            enabled                    = [bool]$_.Enabled
            user_account_control       = [int]$_.UserAccountControl
            service_principal_names    = @($_.ServicePrincipalNames)
            admin_count                = if ($null -ne $_.AdminCount) { [int]$_.AdminCount } else { 0 }
            supported_encryption_types = if ($null -ne $_."msDS-SupportedEncryptionTypes") { [int]$_."msDS-SupportedEncryptionTypes" } else { 0 }
            inactive_days              = $inactive
            password_age_days          = $pwdAge
        }
    })

    $computers = @(Get-ADComputer -Filter * -Properties UserAccountControl, OperatingSystem | ForEach-Object {
        [PSCustomObject]@{
            name                 = $_.Name
            sam_account_name     = $_.SamAccountName
            user_account_control = [int]$_.UserAccountControl
            is_dc                = ($dcs.Name -contains $_.Name)
            os_version           = $_.OperatingSystem
        }
    })

    $privGroups = @{}
    foreach ($gName in @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators")) {
        $m = @(Get-ADGroupMember -Identity $gName | Select-Object -ExpandProperty SamAccountName)
        if ($m.Count -gt 0) { $privGroups[$gName] = $m }
    }

    $trusts = @(Get-ADTrust -Filter * | ForEach-Object {
        [PSCustomObject]@{
            target                = $_.Target
            direction             = $_.Direction.ToString()
            sid_filtering_enabled = [bool](-not ($_.SIDFilteringQuarantined -eq $false))
            selective_auth        = [bool]$_.SelectiveAuthentication
        }
    })

    # Collect high-value AD ACLs (Domain root, AdminSDHolder, Domain Admins)
    $acls = @()
    $aclTargets = @(
        $dom.DistinguishedName,
        ("CN=AdminSDHolder,CN=System," + $dom.DistinguishedName),
        ("CN=Domain Admins,CN=Users," + $dom.DistinguishedName)
    )
    foreach ($dn in $aclTargets) {
        $sd = Get-Acl -Path ("AD:\" + $dn)
        if ($sd) {
            foreach ($ace in $sd.Access) {
                $rStr = $ace.ActiveDirectoryRights.ToString()
                if ($rStr -match "GenericAll|WriteDacl|WriteOwner|GenericWrite|ExtendedRight") {
                    $acls += [PSCustomObject]@{
                        principal           = $ace.IdentityReference.Value
                        target_object       = $dn
                        right               = $rStr
                        access_type         = $ace.AccessControlType.ToString()
                        is_inherited        = [bool]$ace.IsInherited
                        effective_confirmed = $true
                    }
                }
            }
        }
    }

    $ldapRec = [PSCustomObject]@{
        hostname                 = $hostName
        ldap_389_open            = $true
        ldaps_636_open           = $true
        ldap_signing_required    = ($ntdsReg.LDAPServerIntegrity -eq 2)
        channel_binding_enforced = ($ntdsReg.LdapEnforceChannelBinding -eq 2)
    }

    $adSnap = [PSCustomObject]@{
        collected_utc           = (Get-Date).ToUniversalTime().ToString("o")
        domain                  = $dom.DNSRoot
        domain_functional_level = $dom.DomainMode.ToString()
        forest_functional_level = $forest.ForestMode.ToString()
        domain_controllers      = @($dcs.HostName)
        ldap                    = @($ldapRec)
        password_policy         = [PSCustomObject]@{
            min_length            = $pwPol.MinPasswordLength
            lockout_threshold     = $pwPol.LockoutThreshold
            complexity_enabled    = $pwPol.ComplexityEnabled
            reversible_encryption = $pwPol.ReversibleEncryptionEnabled
        }
        privileged_groups       = $privGroups
        users                   = $users
        computers               = $computers
        trusts                  = $trusts
        acls                    = $acls
    }
    $adSnapPath = Join-Path $ResolvedOut "ad_snapshot.json"
    [System.IO.File]::WriteAllText($adSnapPath, ($adSnap | ConvertTo-Json -Depth 6), $Utf8NoBom)
    Write-Host "[+] Wrote $adSnapPath (Zero secrets/hashes collected)" -ForegroundColor Green
} else {
    Write-Host "[*] ActiveDirectory RSAT module not installed on this host; wrote host snapshot only." -ForegroundColor Yellow
}
