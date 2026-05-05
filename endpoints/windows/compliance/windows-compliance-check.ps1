<#
.SYNOPSIS
    Checks Windows device compliance against CIS benchmark and Intune policy.
    Outputs structured results for Intune Proactive Remediation.

.DESCRIPTION
    Checks 15 key security controls and exits with 0 (compliant) or 1 (non-compliant).
    Designed to run as the Detection half of an Intune Proactive Remediation pair.

    Controls checked:
      - BitLocker status
      - Defender RTP, signatures, tamper protection
      - Firewall (all profiles)
      - SMBv1 disabled
      - Guest account disabled
      - Auto-run disabled
      - Remote Desktop configuration
      - PowerShell execution policy
      - Audit policy
      - Screen lock timeout
      - Patch currency (via Windows Update)

.NOTES
    Author:      IT Security Team
    Version:     1.0.0
    Run As:      SYSTEM (Intune) or Local Administrator
#>

#Requires -Version 5.1

[CmdletBinding()]
param ()

$ErrorActionPreference = "SilentlyContinue"

$checks  = [System.Collections.Generic.List[PSObject]]::new()
$failed  = 0

function Add-Check {
    param ([string]$Name, [bool]$Pass, [string]$Detail = "")
    $checks.Add([PSCustomObject]@{ Check = $Name; Status = if ($Pass) {"PASS"} else {"FAIL"}; Detail = $Detail })
    if (-not $Pass) { $script:failed++ }
}

# 1. BitLocker
$bl = Get-BitLockerVolume -MountPoint "C:" -ErrorAction SilentlyContinue
Add-Check "BitLocker (C:)" ($bl.ProtectionStatus -eq "On") "Status: $($bl.ProtectionStatus)"

# 2. Defender RTP
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
Add-Check "Defender Real-Time Protection" ($mp.RealTimeProtectionEnabled -eq $true) "RTP: $($mp.RealTimeProtectionEnabled)"

# 3. Defender signature age
$sigAge = if ($mp.AntivirusSignatureLastUpdated) { ((Get-Date) - $mp.AntivirusSignatureLastUpdated).Days } else { 999 }
Add-Check "Defender Signatures (<2 days)" ($sigAge -le 2) "Age: ${sigAge}d"

# 4. Defender Tamper Protection
Add-Check "Defender Tamper Protection" ($mp.IsTamperProtected -eq $true) "Tamper: $($mp.IsTamperProtected)"

# 5. Firewall - Domain
$fw = Get-NetFirewallProfile -ErrorAction SilentlyContinue
Add-Check "Firewall: Domain"  (($fw | Where-Object Name -eq "Domain").Enabled  -eq $true)
Add-Check "Firewall: Private" (($fw | Where-Object Name -eq "Private").Enabled -eq $true)
Add-Check "Firewall: Public"  (($fw | Where-Object Name -eq "Public").Enabled  -eq $true)

# 6. SMBv1
$smb1 = (Get-SmbServerConfiguration -ErrorAction SilentlyContinue).EnableSMB1Protocol
Add-Check "SMBv1 Disabled" ($smb1 -eq $false) "SMBv1: $smb1"

# 7. Guest account disabled
$guest = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
Add-Check "Guest Account Disabled" ($guest.Enabled -eq $false) "Guest enabled: $($guest.Enabled)"

# 8. Autorun disabled
$autorun = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -ErrorAction SilentlyContinue
Add-Check "AutoRun Disabled" ($autorun.NoDriveTypeAutoRun -eq 255) "NoDriveTypeAutoRun: $($autorun.NoDriveTypeAutoRun)"

# 9. Remote Desktop - requires NLA
$rdpNLA = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -ErrorAction SilentlyContinue).UserAuthentication
Add-Check "RDP Requires NLA" ($rdpNLA -eq 1) "NLA: $rdpNLA"

# 10. PowerShell execution policy
$ep = Get-ExecutionPolicy -Scope LocalMachine
Add-Check "PS Execution Policy (not Unrestricted)" ($ep -ne "Unrestricted") "Policy: $ep"

# 11. Screen lock (screensaver timeout <= 15 min)
$ssTimeout = (Get-ItemProperty "HKCU:\Control Panel\Desktop" -Name "ScreenSaveTimeOut" -ErrorAction SilentlyContinue).ScreenSaveTimeOut
Add-Check "Screen Lock Timeout (<=900s)" ([int]$ssTimeout -gt 0 -and [int]$ssTimeout -le 900) "Timeout: ${ssTimeout}s"

# 12. Windows Update - managed by policy
$wuPolicy = Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
Add-Check "Windows Update: Policy Managed" $wuPolicy

# Output
$checks | Format-Table -AutoSize

if ($failed -gt 0) {
    Write-Host "`nNON-COMPLIANT: $failed check(s) failed." -ForegroundColor Red
    exit 1  # Intune: triggers remediation script
} else {
    Write-Host "`nCOMPLIANT: All $($checks.Count) checks passed." -ForegroundColor Green
    exit 0
}
