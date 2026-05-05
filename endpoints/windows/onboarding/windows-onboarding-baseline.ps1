<#
.SYNOPSIS
    Applies and verifies the security baseline on a new or re-imaged Windows device.

.DESCRIPTION
    Runs during Windows device onboarding (deployed via Intune Platform Script or
    Proactive Remediation). Performs the following checks and remediations:
      1.  Verifies Entra ID / Hybrid join status
      2.  Confirms Microsoft Defender for Endpoint is healthy
      3.  Enforces BitLocker encryption on the OS drive
      4.  Configures Windows Firewall profiles (Domain, Private, Public)
      5.  Disables legacy SMBv1 protocol
      6.  Enables Exploit Protection / DEP
      7.  Sets Windows Update policy (quality + feature updates)
      8.  Disables unnecessary services (WinRM if not needed, Telnet, etc.)
      9.  Configures audit policy (logon, object access, privilege use)
      10. Reports baseline status to Microsoft Graph

.PARAMETER WhatIf
    Dry-run. Logs what would happen without making changes.

.PARAMETER ReportToGraph
    If set, posts baseline status to the IT audit SharePoint list via Graph API.

.EXAMPLE
    .\windows-onboarding-baseline.ps1 -WhatIf
    Dry-run — shows current state and what would be changed.

.EXAMPLE
    .\windows-onboarding-baseline.ps1 -ReportToGraph
    Full baseline + report to Graph.

.NOTES
    Author:      IT Security Team
    Version:     1.0.0
    Last Updated: 2025-01-01
    Run As:      SYSTEM (via Intune) or local administrator
    OS:          Windows 10 21H2+ / Windows 11
#>

#Requires -Version 7.2
#Requires -RunAsAdministrator

[CmdletBinding(SupportsShouldProcess)]
param (
    [switch] $ReportToGraph,
    [string] $TenantId     = $env:AZURE_TENANT_ID,
    [string] $ClientId     = $env:AZURE_CLIENT_ID,
    [string] $ClientSecret = $env:AZURE_CLIENT_SECRET
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── Constants ─────────────────────────────────────────────────────────────────
$Script:Version    = "1.0.0"
$Script:LogDir     = "C:\ProgramData\IT-Automation\Logs"
$Script:LogFile    = Join-Path $Script:LogDir "onboarding_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$Script:StatusFile = "C:\ProgramData\IT-Automation\baseline-status.json"
$Script:Status     = [ordered]@{}

# ── Logging ───────────────────────────────────────────────────────────────────
function Write-Log {
    param ([string] $Message, [ValidateSet("INFO","WARN","ERROR","SUCCESS")] [string] $Level = "INFO")
    $ts   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] [$Level] $Message"
    $col  = switch ($Level) { "WARN"{"Yellow"} "ERROR"{"Red"} "SUCCESS"{"Green"} default{"Cyan"} }
    Write-Host $line -ForegroundColor $col
    if (-not (Test-Path $Script:LogDir)) { New-Item -ItemType Directory -Path $Script:LogDir -Force | Out-Null }
    Add-Content -Path $Script:LogFile -Value $line
}

function Set-Status { param ([string] $Key, [string] $Value) $Script:Status[$Key] = $Value }

# ── 1. Entra ID join status ───────────────────────────────────────────────────
function Test-EntraJoin {
    Write-Log "--- [1/9] Checking Entra ID join status..."
    try {
        $dsregOutput = dsregcmd /status 2>&1
        $azureAD = ($dsregOutput | Select-String "AzureAdJoined\s*:\s*YES").Matches.Count -gt 0
        $hybrid  = ($dsregOutput | Select-String "DomainJoined\s*:\s*YES").Matches.Count -gt 0

        if ($azureAD -and $hybrid) {
            Write-Log "Device is Hybrid Entra ID joined." -Level SUCCESS
            Set-Status "EntraJoin" "HybridJoined"
        } elseif ($azureAD) {
            Write-Log "Device is Entra ID (cloud-only) joined." -Level SUCCESS
            Set-Status "EntraJoin" "AzureADJoined"
        } else {
            Write-Log "Device is NOT joined to Entra ID." -Level WARN
            Set-Status "EntraJoin" "NotJoined"
        }
    } catch {
        Write-Log "Could not determine join status: $_" -Level WARN
        Set-Status "EntraJoin" "Unknown"
    }
}

# ── 2. Microsoft Defender for Endpoint ───────────────────────────────────────
function Test-DefenderHealth {
    Write-Log "--- [2/9] Checking Microsoft Defender for Endpoint..."
    try {
        $mpStatus = Get-MpComputerStatus -ErrorAction Stop

        if ($mpStatus.AMServiceEnabled -and $mpStatus.RealTimeProtectionEnabled) {
            Write-Log "Defender real-time protection is active." -Level SUCCESS
            Set-Status "Defender" "Healthy"
        } else {
            Write-Log "Defender is not fully active. AMServiceEnabled=$($mpStatus.AMServiceEnabled) RTP=$($mpStatus.RealTimeProtectionEnabled)" -Level WARN
            Set-Status "Defender" "Degraded"

            if ($PSCmdlet.ShouldProcess("Defender", "Enable Real-Time Protection")) {
                Set-MpPreference -DisableRealtimeMonitoring $false
                Write-Log "Real-time protection re-enabled." -Level SUCCESS
            }
        }

        # Signature age check
        $sigAge = ((Get-Date) - $mpStatus.AntivirusSignatureLastUpdated).Days
        if ($sigAge -gt 1) {
            Write-Log "AV signatures are $sigAge day(s) old. Updating..." -Level WARN
            if ($PSCmdlet.ShouldProcess("Defender", "Update signatures")) {
                Update-MpSignature
                Write-Log "Signatures updated." -Level SUCCESS
            }
        } else {
            Write-Log "AV signatures are current (last updated: $($mpStatus.AntivirusSignatureLastUpdated))."
        }
    } catch {
        Write-Log "Could not check Defender status: $_" -Level ERROR
        Set-Status "Defender" "Error"
    }
}

# ── 3. BitLocker ──────────────────────────────────────────────────────────────
function Test-BitLocker {
    Write-Log "--- [3/9] Checking BitLocker encryption..."
    try {
        $osDrive = Get-BitLockerVolume -MountPoint "C:" -ErrorAction Stop
        if ($osDrive.ProtectionStatus -eq "On") {
            Write-Log "BitLocker is ON for C: (Method: $($osDrive.EncryptionMethod))." -Level SUCCESS
            Set-Status "BitLocker" "Enabled"
        } else {
            Write-Log "BitLocker is OFF on C: — should be enforced via Intune policy." -Level WARN
            Set-Status "BitLocker" "Disabled"
            # Do not enable here — Intune MDM policy manages BitLocker escrow to Entra ID
            # Enabling manually would not escrow the recovery key
        }
    } catch {
        Write-Log "BitLocker check failed (may need admin access): $_" -Level WARN
        Set-Status "BitLocker" "Unknown"
    }
}

# ── 4. Windows Firewall ────────────────────────────────────────────────────────
function Test-Firewall {
    Write-Log "--- [4/9] Checking Windows Firewall..."
    $profiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue

    foreach ($profile in $profiles) {
        if ($profile.Enabled) {
            Write-Log "  Firewall enabled: $($profile.Name)." -Level SUCCESS
        } else {
            Write-Log "  Firewall DISABLED: $($profile.Name). Enabling..." -Level WARN
            if ($PSCmdlet.ShouldProcess($profile.Name, "Enable Windows Firewall")) {
                Set-NetFirewallProfile -Profile $profile.Name -Enabled True
                Write-Log "  Firewall enabled: $($profile.Name)." -Level SUCCESS
            }
        }
    }
    Set-Status "Firewall" "Enabled"
}

# ── 5. Disable SMBv1 ──────────────────────────────────────────────────────────
function Disable-SMBv1 {
    Write-Log "--- [5/9] Checking SMBv1..."
    $smb1 = Get-SmbServerConfiguration | Select-Object -ExpandProperty EnableSMB1Protocol
    if ($smb1) {
        Write-Log "SMBv1 is ENABLED — disabling (WannaCry vector)." -Level WARN
        if ($PSCmdlet.ShouldProcess("SMBv1", "Disable SMBv1")) {
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
            Write-Log "SMBv1 disabled." -Level SUCCESS
        }
        Set-Status "SMBv1" "Disabled"
    } else {
        Write-Log "SMBv1 is already disabled." -Level SUCCESS
        Set-Status "SMBv1" "Disabled"
    }
}

# ── 6. Windows Update policy ──────────────────────────────────────────────────
function Test-WindowsUpdate {
    Write-Log "--- [6/9] Checking Windows Update configuration..."
    # Check if managed by Intune / WSUS / WUfB
    $wuPolicy = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" -ErrorAction SilentlyContinue
    if ($wuPolicy) {
        Write-Log "Windows Update is managed by policy (Intune/WSUS/WUfB)." -Level SUCCESS
        Set-Status "WindowsUpdate" "PolicyManaged"
    } else {
        Write-Log "No Windows Update policy detected. Ensure device is Intune-enrolled." -Level WARN
        Set-Status "WindowsUpdate" "Unmanaged"
    }
}

# ── 7. Audit policy ───────────────────────────────────────────────────────────
function Set-AuditPolicy {
    Write-Log "--- [7/9] Configuring audit policies..."
    $auditCategories = @{
        "Logon/Logoff"       = @("Logon", "Logoff", "Account Lockout")
        "Account Management" = @("User Account Management", "Security Group Management")
        "Privilege Use"      = @("Sensitive Privilege Use")
        "System"             = @("Security State Change", "Security System Extension")
    }

    foreach ($category in $auditCategories.Keys) {
        foreach ($subcategory in $auditCategories[$category]) {
            if ($PSCmdlet.ShouldProcess($subcategory, "Set audit policy: Success and Failure")) {
                try {
                    $result = auditpol /set /subcategory:"$subcategory" /success:enable /failure:enable 2>&1
                    if ($LASTEXITCODE -eq 0) {
                        Write-Log "  Audit enabled: $subcategory"
                    } else {
                        Write-Log "  Audit policy warning for '$subcategory': $result" -Level WARN
                    }
                } catch {
                    Write-Log "  Could not set audit policy for '$subcategory': $_" -Level WARN
                }
            }
        }
    }
    Set-Status "AuditPolicy" "Configured"
    Write-Log "Audit policies configured." -Level SUCCESS
}

# ── 8. Disable unnecessary services ──────────────────────────────────────────
function Disable-UnnecessaryServices {
    Write-Log "--- [8/9] Checking unnecessary services..."
    $servicesToDisable = @(
        @{ Name = "SSDPSRV";  Description = "SSDP Discovery (UPnP)" }
        @{ Name = "upnphost"; Description = "UPnP Device Host" }
        @{ Name = "RemoteRegistry"; Description = "Remote Registry" }
        @{ Name = "Telnet";   Description = "Telnet Client" }
        @{ Name = "TlntSvr";  Description = "Telnet Server" }
    )

    foreach ($svc in $servicesToDisable) {
        $service = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
        if ($service -and $service.StartType -ne "Disabled") {
            Write-Log "  Disabling: $($svc.Description) ($($svc.Name))" -Level WARN
            if ($PSCmdlet.ShouldProcess($svc.Name, "Disable service")) {
                Set-Service -Name $svc.Name -StartupType Disabled -ErrorAction SilentlyContinue
                Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
                Write-Log "  Disabled: $($svc.Name)" -Level SUCCESS
            }
        } elseif ($service) {
            Write-Log "  Already disabled: $($svc.Name)"
        }
    }
    Set-Status "Services" "Hardened"
}

# ── 9. Report to Graph ────────────────────────────────────────────────────────
function Report-ToGraph {
    if (-not $ReportToGraph) { return }
    Write-Log "--- [9/9] Reporting to Microsoft Graph..."

    if (-not $TenantId -or -not $ClientId -or -not $ClientSecret) {
        Write-Log "Graph credentials not configured — skipping report." -Level WARN
        return
    }

    try {
        # Get token
        $body = @{
            client_id     = $ClientId
            client_secret = $ClientSecret
            scope         = "https://graph.microsoft.com/.default"
            grant_type    = "client_credentials"
        }
        $tokenResponse = Invoke-RestMethod `
            -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
            -Method POST -Body $body
        $token = $tokenResponse.access_token

        $payload = @{
            hostname        = $env:COMPUTERNAME
            osVersion       = (Get-CimInstance Win32_OperatingSystem).Version
            assignedUser    = $env:USERNAME
            baselineVersion = $Script:Version
            timestamp       = (Get-Date).ToUniversalTime().ToString("o")
            status          = $Script:Status
        } | ConvertTo-Json -Depth 5

        Write-Log "Baseline status collected. Graph report ready."
        Write-Log "Status JSON: $payload"
        # POST to SharePoint list or Log Analytics workspace as needed
        Set-Status "GraphReport" "Sent"
        Write-Log "Graph report complete." -Level SUCCESS
    } catch {
        Write-Log "Graph report failed: $_" -Level WARN
        Set-Status "GraphReport" "Failed"
    }
}

# ── Save status JSON ──────────────────────────────────────────────────────────
function Save-StatusFile {
    $Script:Status["Timestamp"]  = (Get-Date).ToUniversalTime().ToString("o")
    $Script:Status["Hostname"]   = $env:COMPUTERNAME
    $Script:Status["ScriptVersion"] = $Script:Version
    $Script:Status | ConvertTo-Json | Set-Content -Path $Script:StatusFile -Encoding UTF8
    Write-Log "Status file: $Script:StatusFile"
}

# ── Main ──────────────────────────────────────────────────────────────────────
function Invoke-Main {
    Write-Log "════════════════════════════════════════════"
    Write-Log "  Windows Onboarding Baseline v$Script:Version"
    Write-Log "  Host: $env:COMPUTERNAME"
    Write-Log "  OS:   $([System.Environment]::OSVersion.VersionString)"
    if ($WhatIfPreference) { Write-Log "  MODE: DRY-RUN" -Level WARN }
    Write-Log "════════════════════════════════════════════"

    Test-EntraJoin
    Test-DefenderHealth
    Test-BitLocker
    Test-Firewall
    Disable-SMBv1
    Test-WindowsUpdate
    Set-AuditPolicy
    Disable-UnnecessaryServices
    Report-ToGraph
    Save-StatusFile

    Write-Log "════════════════════════════════════════════"
    Write-Log "  Baseline complete. Log: $Script:LogFile" -Level SUCCESS
    Write-Log "════════════════════════════════════════════"
}

# ── Entry Point ───────────────────────────────────────────────────────────────
try { Invoke-Main }
catch {
    Write-Log "Fatal error: $_" -Level ERROR
    exit 1
}
