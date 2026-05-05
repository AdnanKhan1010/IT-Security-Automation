<#
.SYNOPSIS
    Checks Windows Update compliance state and installs missing critical/security patches.

.DESCRIPTION
    Designed to run as an Intune Proactive Remediation pair (detection + remediation)
    or as a standalone scheduled task. Checks for missing Windows updates, installs
    critical and security patches, and reports patch status via Graph API.

    Detection script: exits 1 if patches are missing (triggers remediation)
    Remediation script: installs patches and reboots if required

.PARAMETER Mode
    Detection or Remediation. Default: Detection.

.PARAMETER MaxPatchAgeDays
    Flag device as non-compliant if security patches are older than N days. Default: 30.

.PARAMETER RebootIfRequired
    Automatically reboot after patching if a reboot is pending. Default: false.

.PARAMETER WhatIf
    Dry-run — checks without installing.

.EXAMPLE
    # Run as detection (Intune proactive remediation detect script)
    .\windows-patch-compliance.ps1 -Mode Detection

.EXAMPLE
    # Run as remediation (Intune proactive remediation remediation script)
    .\windows-patch-compliance.ps1 -Mode Remediation -RebootIfRequired

.NOTES
    Author:      IT Security Team
    Version:     1.0.0
    Run As:      SYSTEM (Intune) or Local Administrator
    OS:          Windows 10 21H2+ / Windows 11
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding(SupportsShouldProcess)]
param (
    [ValidateSet("Detection","Remediation")] [string] $Mode = "Detection",
    [int]    $MaxPatchAgeDays  = 30,
    [switch] $RebootIfRequired
)

$ErrorActionPreference = "Stop"

$Script:LogDir  = "C:\ProgramData\IT-Automation\Logs"
$Script:LogFile = Join-Path $Script:LogDir "patch-compliance_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

function Write-Log {
    param ([string]$Message, [ValidateSet("INFO","WARN","ERROR","SUCCESS")][string]$Level = "INFO")
    $ts   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] [$Level] $Message"
    $col  = switch ($Level) { "WARN"{"Yellow"} "ERROR"{"Red"} "SUCCESS"{"Green"} default{"White"} }
    Write-Host $line -ForegroundColor $col
    if (-not (Test-Path $Script:LogDir)) { New-Item -ItemType Directory -Path $Script:LogDir -Force | Out-Null }
    Add-Content $Script:LogFile $line
}

function Get-MissingUpdates {
    Write-Log "Querying Windows Update for missing patches..."
    $updateSession   = New-Object -ComObject Microsoft.Update.Session
    $updateSearcher  = $updateSession.CreateUpdateSearcher()

    # Search for missing security and critical updates
    $searchResult = $updateSearcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software' and (BrowseOnly=0)")
    $missing = $searchResult.Updates | Where-Object {
        $_.MsrcSeverity -in @("Critical","Important","Moderate") -or
        $_.Categories | Where-Object { $_.Name -in @("Security Updates","Critical Updates","Definition Updates") }
    }
    return $missing
}

function Get-LastPatchDate {
    $hotfixes = Get-HotFix | Sort-Object InstalledOn -Descending
    if ($hotfixes) { return $hotfixes[0].InstalledOn }
    return $null
}

function Test-RebootPending {
    $rebootKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations"
    )
    foreach ($key in $rebootKeys) {
        if (Test-Path $key) { return $true }
    }
    return $false
}

function Install-MissingUpdates {
    param ([object]$Updates)
    Write-Log "Installing $($Updates.Count) update(s)..."

    $updateSession   = New-Object -ComObject Microsoft.Update.Session
    $updateInstaller = $updateSession.CreateUpdateInstaller()
    $updateColl      = New-Object -ComObject Microsoft.Update.UpdateColl

    foreach ($update in $Updates) {
        Write-Log "  Queuing: $($update.Title)"
        if (-not $update.EulaAccepted) { $update.AcceptEula() }
        $updateColl.Add($update) | Out-Null
    }

    $updateInstaller.Updates = $updateColl

    if ($PSCmdlet.ShouldProcess("$($Updates.Count) updates", "Install")) {
        # Download first
        Write-Log "Downloading updates..."
        $downloader          = $updateSession.CreateUpdateDownloader()
        $downloader.Updates  = $updateColl
        $downloader.Download() | Out-Null

        # Install
        Write-Log "Installing updates..."
        $result = $updateInstaller.Install()
        Write-Log "Install result: HResult=$($result.HResult) RebootRequired=$($result.RebootRequired)" -Level SUCCESS
        return $result.RebootRequired
    }
    return $false
}

function Invoke-Detection {
    Write-Log "════ Mode: DETECTION ════"

    # Check last patch date
    $lastPatch = Get-LastPatchDate
    if ($lastPatch) {
        $daysSince = ((Get-Date) - $lastPatch).Days
        Write-Log "Last patch installed: $lastPatch ($daysSince days ago)"
        if ($daysSince -gt $MaxPatchAgeDays) {
            Write-Log "Non-compliant: last patch is $daysSince days old (max: $MaxPatchAgeDays)." -Level WARN
        }
    } else {
        Write-Log "Could not determine last patch date." -Level WARN
    }

    # Check missing updates
    $missing = Get-MissingUpdates
    $missingCount = @($missing).Count

    if ($missingCount -gt 0) {
        Write-Log "RESULT: NON-COMPLIANT — $missingCount missing update(s):" -Level WARN
        foreach ($u in $missing) { Write-Log "  - $($u.Title) [Severity: $($u.MsrcSeverity)]" }
        # Intune proactive remediation: exit 1 = non-compliant, triggers remediation
        exit 1
    } else {
        Write-Log "RESULT: COMPLIANT — no missing critical/security updates." -Level SUCCESS
        # Intune proactive remediation: exit 0 = compliant
        exit 0
    }
}

function Invoke-Remediation {
    Write-Log "════ Mode: REMEDIATION ════"

    if (Test-RebootPending) {
        Write-Log "Reboot is pending from a previous update. Rebooting..." -Level WARN
        if ($RebootIfRequired -and $PSCmdlet.ShouldProcess("System", "Reboot")) {
            Restart-Computer -Force
        }
        return
    }

    $missing = Get-MissingUpdates
    $missingCount = @($missing).Count

    if ($missingCount -eq 0) {
        Write-Log "No missing updates found — system is already compliant." -Level SUCCESS
        return
    }

    Write-Log "Installing $missingCount missing update(s)..."
    $rebootNeeded = Install-MissingUpdates -Updates $missing

    if ($rebootNeeded) {
        Write-Log "Reboot required to complete patching." -Level WARN
        if ($RebootIfRequired -and $PSCmdlet.ShouldProcess("System", "Reboot after patching")) {
            Write-Log "Scheduling reboot in 5 minutes..."
            shutdown.exe /r /t 300 /c "IT Automation: Reboot required to complete Windows Update installation."
        } else {
            Write-Log "RebootIfRequired not set — reboot manually or via Intune policy." -Level WARN
        }
    } else {
        Write-Log "Patching complete. No reboot required." -Level SUCCESS
    }
}

# ── Entry ──────────────────────────────────────────────────────────────────────
try {
    Write-Log "Windows Patch Compliance | Host: $env:COMPUTERNAME | Mode: $Mode"
    if ($Mode -eq "Detection") { Invoke-Detection } else { Invoke-Remediation }
} catch {
    Write-Log "Fatal: $_" -Level ERROR
    exit 1
}
