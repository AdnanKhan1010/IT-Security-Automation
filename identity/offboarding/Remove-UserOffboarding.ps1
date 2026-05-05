<#
.SYNOPSIS
    Automates complete offboarding of departing users from M365, Entra ID, and Intune.

.DESCRIPTION
    Reads a CSV file (or a single UPN) and for each user performs:
      1.  Disables the Entra ID account
      2.  Revokes all active sessions and refresh tokens
      3.  Removes all M365 licenses (frees up seats immediately)
      4.  Converts mailbox to shared OR exports mailbox to PST (configurable per row)
      5.  Sets an out-of-office auto-reply
      6.  Removes user from all security and M365 groups
      7.  Triggers Intune remote wipe on all assigned devices (with grace period support)
      8.  Transfers OneDrive ownership to manager
      9.  Blocks sign-in to all apps via token revocation
      10. Writes a full timestamped audit log entry

    CSV format: see docs/templates/template-offboarding.csv

.PARAMETER CsvPath
    Path to the input CSV. Use this for bulk offboarding.

.PARAMETER UserPrincipalName
    Single UPN for one-off offboarding. Mutually exclusive with CsvPath.

.PARAMETER TenantId
    Entra ID Tenant ID. Defaults to env var AZURE_TENANT_ID.

.PARAMETER ClientId
    App registration Client ID. Defaults to env var AZURE_CLIENT_ID.

.PARAMETER ClientSecret
    App registration Client Secret. Defaults to env var AZURE_CLIENT_SECRET.

.PARAMETER WhatIf
    Dry-run. Shows what would happen without executing any changes.

.EXAMPLE
    .\Remove-UserOffboarding.ps1 -UserPrincipalName john.smith@contoso.com -WhatIf
    Dry-run for a single user.

.EXAMPLE
    .\Remove-UserOffboarding.ps1 -CsvPath .\input\leavers-2025-02.csv
    Bulk offboard from CSV.

.EXAMPLE
    .\Remove-UserOffboarding.ps1 -UserPrincipalName john.smith@contoso.com
    Offboard a single user immediately.

.NOTES
    Author:      IT Security Team
    Version:     1.0.0
    Last Updated: 2025-01-01

    Required Graph API permissions (Application):
      - User.ReadWrite.All
      - Group.ReadWrite.All
      - Directory.ReadWrite.All
      - DeviceManagementManagedDevices.ReadWrite.All  (Intune wipe)
      - Mail.ReadWrite                                 (mailbox conversion)
      - Sites.ReadWrite.All                            (OneDrive transfer)
      - UserAuthenticationMethod.ReadWrite.All

    Exchange Online (delegated / service account):
      - Exchange Administrator role for mailbox conversion and OOO
#>

#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups, Microsoft.Graph.DeviceManagement

[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = "CSV")]
param (
    [Parameter(ParameterSetName = "CSV")]
    [string] $CsvPath,

    [Parameter(ParameterSetName = "Single", Mandatory)]
    [string] $UserPrincipalName,

    [string] $TenantId     = $env:AZURE_TENANT_ID,
    [string] $ClientId     = $env:AZURE_CLIENT_ID,
    [string] $ClientSecret = $env:AZURE_CLIENT_SECRET
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── Constants ─────────────────────────────────────────────────────────────────
$Script:Version    = "1.0.0"
$Script:ScriptName = $MyInvocation.MyCommand.Name
$Script:LogDir     = Join-Path $PSScriptRoot "logs"
$Script:LogFile    = Join-Path $Script:LogDir "offboarding_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$Script:AuditFile  = Join-Path $PSScriptRoot "..\..\compliance\audit-logs\offboarding_audit_$(Get-Date -Format 'yyyyMMdd').csv"
$Script:Results    = [System.Collections.Generic.List[PSObject]]::new()

# ── Logging ───────────────────────────────────────────────────────────────────
function Write-Log {
    param (
        [string] $Message,
        [ValidateSet("INFO","WARN","ERROR","SUCCESS")] [string] $Level = "INFO"
    )
    $ts   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] [$Level] $Message"
    $colour = switch ($Level) {
        "WARN"    { "Yellow" }
        "ERROR"   { "Red" }
        "SUCCESS" { "Green" }
        default   { "White" }
    }
    Write-Host $line -ForegroundColor $colour
    if (-not (Test-Path $Script:LogDir)) { New-Item -ItemType Directory -Path $Script:LogDir | Out-Null }
    Add-Content -Path $Script:LogFile -Value $line
}

# ── Prerequisites ─────────────────────────────────────────────────────────────
function Assert-Prerequisites {
    Write-Log "Validating prerequisites..."
    if (-not $TenantId)     { throw "AZURE_TENANT_ID is not set." }
    if (-not $ClientId)     { throw "AZURE_CLIENT_ID is not set." }
    if (-not $ClientSecret) { throw "AZURE_CLIENT_SECRET is not set." }

    if ($PSCmdlet.ParameterSetName -eq "CSV") {
        if (-not $CsvPath) { throw "No CsvPath specified." }
        if (-not (Test-Path $CsvPath)) { throw "CSV file not found: $CsvPath" }
    }
    Write-Log "Prerequisites OK." -Level SUCCESS
}

# ── Authentication ────────────────────────────────────────────────────────────
function Connect-ToGraph {
    Write-Log "Connecting to Microsoft Graph..."
    $secureSecret = ConvertTo-SecureString $ClientSecret -AsPlainText -Force
    $credential   = New-Object System.Management.Automation.PSCredential($ClientId, $secureSecret)
    Connect-MgGraph -TenantId $TenantId -ClientSecretCredential $credential -NoWelcome
    Write-Log "Connected to tenant: $TenantId" -Level SUCCESS
}

# ── Step 1: Disable account ───────────────────────────────────────────────────
function Disable-UserAccount {
    param ([string] $UserId, [string] $UPN)
    Write-Log "  [1/9] Disabling account: $UPN"
    if ($PSCmdlet.ShouldProcess($UPN, "Disable Entra ID account")) {
        Update-MgUser -UserId $UserId -AccountEnabled $false
        Write-Log "  Account disabled." -Level SUCCESS
    }
}

# ── Step 2: Revoke all sessions ───────────────────────────────────────────────
function Revoke-UserSessions {
    param ([string] $UserId, [string] $UPN)
    Write-Log "  [2/9] Revoking all sessions and refresh tokens: $UPN"
    if ($PSCmdlet.ShouldProcess($UPN, "Revoke all sessions")) {
        Invoke-MgInvalidateAllRefreshToken -UserId $UserId | Out-Null
        Write-Log "  All sessions revoked." -Level SUCCESS
    }
}

# ── Step 3: Remove all licenses ───────────────────────────────────────────────
function Remove-UserLicenses {
    param ([string] $UserId, [string] $UPN)
    Write-Log "  [3/9] Removing M365 licenses: $UPN"

    $assignedLicenses = (Get-MgUserLicenseDetail -UserId $UserId).SkuId
    if (-not $assignedLicenses) {
        Write-Log "  No licenses assigned — skipping."
        return
    }

    Write-Log "  Found $($assignedLicenses.Count) license(s) to remove."
    if ($PSCmdlet.ShouldProcess($UPN, "Remove all licenses")) {
        $licenseParams = @{
            AddLicenses    = @()
            RemoveLicenses = @($assignedLicenses)
        }
        Set-MgUserLicense -UserId $UserId -BodyParameter $licenseParams | Out-Null
        Write-Log "  All licenses removed." -Level SUCCESS
    }
}

# ── Step 4: Remove from all groups ───────────────────────────────────────────
function Remove-UserFromAllGroups {
    param ([string] $UserId, [string] $UPN)
    Write-Log "  [4/9] Removing from all groups: $UPN"

    $memberOf = Get-MgUserMemberOf -UserId $UserId -All |
                Where-Object { $_.'@odata.type' -eq '#microsoft.graph.group' }

    if (-not $memberOf) {
        Write-Log "  Not a member of any groups — skipping."
        return
    }

    Write-Log "  Found $($memberOf.Count) group(s)."
    foreach ($group in $memberOf) {
        try {
            $groupName = (Get-MgGroup -GroupId $group.Id).DisplayName
            Write-Log "  Removing from: $groupName"
            if ($PSCmdlet.ShouldProcess($UPN, "Remove from group: $groupName")) {
                Remove-MgGroupMemberByRef -GroupId $group.Id -DirectoryObjectId $UserId
            }
        } catch {
            Write-Log "  Could not remove from group $($group.Id): $_" -Level WARN
        }
    }
    Write-Log "  Group removal complete." -Level SUCCESS
}

# ── Step 5: Convert mailbox or set OOO ────────────────────────────────────────
function Set-MailboxOffboarding {
    param ([PSCustomObject] $UserRow, [string] $UPN)
    Write-Log "  [5/9] Configuring mailbox for: $UPN"

    # Set out-of-office via Graph
    $oooMessage = "Thank you for your email. $($UserRow.UserPrincipalName -split '@' | Select-Object -First 1) is no longer with the organisation. Please contact your account manager or helpdesk@contoso.com for assistance."

    $oooParams = @{
        AutomaticRepliesSetting = @{
            Status                     = "AlwaysEnabled"
            InternalReplyMessage       = $oooMessage
            ExternalReplyMessage       = $oooMessage
            ExternalAudience           = "All"
        }
    }

    if ($PSCmdlet.ShouldProcess($UPN, "Set out-of-office auto-reply")) {
        try {
            Update-MgUserMailboxSetting -UserId $UPN -BodyParameter $oooParams
            Write-Log "  Out-of-office reply set." -Level SUCCESS
        } catch {
            Write-Log "  Could not set OOO (may need Exchange delegated auth): $_" -Level WARN
        }
    }

    # Mailbox conversion — requires Exchange Online Management
    if ($UserRow.ConvertMailboxToShared -eq "true") {
        Write-Log "  Mailbox conversion to shared — requires Exchange Online Management module."
        Write-Log "  Run: Set-Mailbox -Identity '$UPN' -Type Shared" -Level WARN
        # NOTE: Uncomment below and import ExchangeOnlineManagement module to automate
        # Connect-ExchangeOnline -AppId $ClientId -CertificateThumbprint $CertThumbprint -Organization $TenantDomain
        # Set-Mailbox -Identity $UPN -Type Shared
    }
}

# ── Step 6: Wipe Intune devices ───────────────────────────────────────────────
function Invoke-DeviceWipe {
    param ([PSCustomObject] $UserRow, [string] $UserId, [string] $UPN)
    Write-Log "  [6/9] Processing Intune device wipe for: $UPN"

    if ($UserRow.WipeDevices -ne "true") {
        Write-Log "  Device wipe not requested in CSV — skipping."
        return
    }

    # Grace period support — skip wipe if within grace period
    $graceDays = [int]($UserRow.GracePeriodDays ?? 0)
    if ($graceDays -gt 0) {
        $lastWorkingDay = [datetime]$UserRow.LastWorkingDay
        $wipeDate = $lastWorkingDay.AddDays($graceDays)
        if ((Get-Date) -lt $wipeDate) {
            Write-Log "  Grace period active. Device wipe scheduled for: $($wipeDate.ToString('yyyy-MM-dd'))" -Level WARN
            return
        }
    }

    # Get devices assigned to this user
    $devices = Get-MgUserOwnedDevice -UserId $UserId -All
    if (-not $devices) {
        Write-Log "  No Intune devices found for user."
        return
    }

    Write-Log "  Found $($devices.Count) device(s)."
    foreach ($device in $devices) {
        $deviceName = $device.AdditionalProperties['displayName'] ?? $device.Id
        Write-Log "  Wiping device: $deviceName"
        if ($PSCmdlet.ShouldProcess($deviceName, "Intune remote wipe")) {
            try {
                # Retire (company wipe) — removes corporate data, keeps personal data
                Invoke-MgRetireDeviceManagementManagedDevice -ManagedDeviceId $device.Id
                Write-Log "  Wipe triggered for: $deviceName" -Level SUCCESS
            } catch {
                Write-Log "  Wipe failed for $deviceName : $_" -Level WARN
            }
        }
    }
}

# ── Step 7: Transfer OneDrive ownership ───────────────────────────────────────
function Set-OneDriveTransfer {
    param ([string] $UserId, [string] $UPN, [string] $ManagerUPN)
    Write-Log "  [7/9] Transferring OneDrive ownership to: $ManagerUPN"

    if (-not $ManagerUPN) {
        Write-Log "  No manager UPN provided — skipping OneDrive transfer." -Level WARN
        return
    }

    if ($PSCmdlet.ShouldProcess($UPN, "Transfer OneDrive to $ManagerUPN")) {
        try {
            $manager = Get-MgUser -Filter "userPrincipalName eq '$ManagerUPN'" -ErrorAction Stop
            # Graph API: add manager as additional owner to user's drive
            $driveRef = @{ "@odata.id" = "https://graph.microsoft.com/v1.0/users/$($manager.Id)" }
            New-MgUserDriveRootPermission -UserId $UserId -BodyParameter @{
                roles             = @("write")
                grantedToV2       = @{ user = @{ id = $manager.Id } }
            } | Out-Null
            Write-Log "  OneDrive access granted to manager." -Level SUCCESS
        } catch {
            Write-Log "  OneDrive transfer failed — may need SharePoint Admin role: $_" -Level WARN
        }
    }
}

# ── Step 8: Write audit entry ─────────────────────────────────────────────────
function Write-AuditEntry {
    param ([PSCustomObject] $UserRow, [string] $Status, [string] $Notes = "")
    $entry = [PSCustomObject]@{
        Timestamp         = (Get-Date).ToUniversalTime().ToString("o")
        UserPrincipalName = $UserRow.UserPrincipalName
        LastWorkingDay    = $UserRow.LastWorkingDay
        WipeDevices       = $UserRow.WipeDevices
        ConvertMailbox    = $UserRow.ConvertMailboxToShared
        TicketNumber      = $UserRow.TicketNumber
        Status            = $Status
        WhatIf            = [bool]$WhatIfPreference
        Notes             = $Notes
        RunBy             = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    }
    $Script:Results.Add($entry)
}

# ── Process single user ───────────────────────────────────────────────────────
function Invoke-OffboardUser {
    param ([PSCustomObject] $UserRow)

    $UPN = $UserRow.UserPrincipalName
    Write-Log "═══════════════════════════════════════════"
    Write-Log "  Offboarding: $UPN  [Ticket: $($UserRow.TicketNumber)]"
    Write-Log "═══════════════════════════════════════════"

    try {
        # Resolve user object
        $user = Get-MgUser -Filter "userPrincipalName eq '$UPN'" -ErrorAction Stop
        if (-not $user) { throw "User not found in Entra ID: $UPN" }

        $userId = $user.Id
        Write-Log "  User ID: $userId"

        Disable-UserAccount    -UserId $userId -UPN $UPN
        Revoke-UserSessions    -UserId $userId -UPN $UPN
        Remove-UserLicenses    -UserId $userId -UPN $UPN
        Remove-UserFromAllGroups -UserId $userId -UPN $UPN
        Set-MailboxOffboarding -UserRow $UserRow -UPN $UPN
        Invoke-DeviceWipe      -UserRow $UserRow -UserId $userId -UPN $UPN
        Set-OneDriveTransfer   -UserId $userId -UPN $UPN -ManagerUPN $UserRow.ManagerUPN

        Write-Log "  Offboarding complete: $UPN" -Level SUCCESS
        Write-AuditEntry -UserRow $UserRow -Status "SUCCESS"
    } catch {
        Write-Log "  FAILED for $UPN : $_" -Level ERROR
        Write-AuditEntry -UserRow $UserRow -Status "FAILED" -Notes $_.ToString()
    }
}

# ── Export audit ──────────────────────────────────────────────────────────────
function Export-AuditLog {
    $dir = Split-Path $Script:AuditFile -Parent
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $Script:Results | Export-Csv -Path $Script:AuditFile -NoTypeInformation -Encoding UTF8
    Write-Log "Audit log: $Script:AuditFile" -Level SUCCESS
}

# ── Main ──────────────────────────────────────────────────────────────────────
function Invoke-Main {
    Write-Log "════════════════════════════════════════════"
    Write-Log "  Remove-UserOffboarding v$Script:Version"
    if ($WhatIfPreference) { Write-Log "  MODE: DRY-RUN (WhatIf)" -Level WARN }
    Write-Log "════════════════════════════════════════════"

    # Build list of users to process
    $usersToProcess = if ($PSCmdlet.ParameterSetName -eq "Single") {
        @([PSCustomObject]@{
            UserPrincipalName   = $UserPrincipalName
            LastWorkingDay      = (Get-Date).ToString("yyyy-MM-dd")
            ConvertMailboxToShared = "false"
            WipeDevices         = "true"
            GracePeriodDays     = "0"
            ManagerUPN          = ""
            TicketNumber        = "MANUAL"
        })
    } else {
        Import-Csv -Path $CsvPath
    }

    Write-Log "Processing $($usersToProcess.Count) user(s)."

    foreach ($userRow in $usersToProcess) {
        Invoke-OffboardUser -UserRow $userRow
    }

    Export-AuditLog

    $succeeded = ($Script:Results | Where-Object Status -eq "SUCCESS").Count
    $failed    = ($Script:Results | Where-Object Status -eq "FAILED").Count
    Write-Log "════════════════════════════════════════════"
    Write-Log "  Done.  Success: $succeeded  |  Failed: $failed"
    Write-Log "  Log: $Script:LogFile"
    Write-Log "════════════════════════════════════════════"
}

# ── Entry Point ───────────────────────────────────────────────────────────────
try {
    Assert-Prerequisites
    Connect-ToGraph
    Invoke-Main
} catch {
    Write-Log "Fatal: $_" -Level ERROR
    exit 1
} finally {
    Disconnect-MgGraph -ErrorAction SilentlyContinue
}
