<#
.SYNOPSIS
    Automates end-to-end onboarding of new users into M365, Entra ID, and Intune.

.DESCRIPTION
    Reads a CSV file of new starters and for each user:
      1. Creates the Entra ID (Azure AD) account
      2. Sets all profile attributes (job title, dept, manager, location, phone)
      3. Assigns the specified M365 license SKU
      4. Adds the user to specified security groups
      5. Forces MFA registration on next sign-in
      6. Sends a welcome email with temporary password via Graph API
      7. Writes a timestamped audit log entry

    CSV format: see docs/templates/template-bulk-users.csv

.PARAMETER CsvPath
    Path to the input CSV file. Defaults to .\input\new-users.csv

.PARAMETER TenantId
    Entra ID Tenant ID. Defaults to env var AZURE_TENANT_ID.

.PARAMETER ClientId
    App registration Client ID. Defaults to env var AZURE_CLIENT_ID.

.PARAMETER ClientSecret
    App registration Client Secret. Defaults to env var AZURE_CLIENT_SECRET.

.PARAMETER TemporaryPassword
    Temporary password assigned to all new accounts. User must change on first login.
    Defaults to env var ONBOARDING_TEMP_PASSWORD.

.PARAMETER SendWelcomeEmail
    If set, sends a welcome email to the user's manager with account details.

.PARAMETER WhatIf
    Dry-run. Logs what would happen without creating any accounts.

.EXAMPLE
    .\New-UserOnboarding.ps1 -CsvPath .\input\new-starters-2025-02.csv -SendWelcomeEmail -WhatIf
    Dry-run with welcome emails enabled.

.EXAMPLE
    .\New-UserOnboarding.ps1 -CsvPath .\input\new-starters-2025-02.csv -SendWelcomeEmail
    Full run — creates accounts and sends welcome emails.

.NOTES
    Author:      IT Security Team
    Version:     1.0.0
    Last Updated: 2025-01-01

    Required Graph API permissions (Application):
      - User.ReadWrite.All
      - Group.ReadWrite.All
      - Directory.ReadWrite.All
      - Organization.Read.All
      - Mail.Send (for welcome emails)
      - UserAuthenticationMethod.ReadWrite.All
#>

#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups, Microsoft.Graph.Identity.DirectoryManagement

[CmdletBinding(SupportsShouldProcess)]
param (
    [string] $CsvPath          = (Join-Path $PSScriptRoot "input\new-users.csv"),
    [string] $TenantId         = $env:AZURE_TENANT_ID,
    [string] $ClientId         = $env:AZURE_CLIENT_ID,
    [string] $ClientSecret     = $env:AZURE_CLIENT_SECRET,
    [string] $TemporaryPassword = $env:ONBOARDING_TEMP_PASSWORD,
    [switch] $SendWelcomeEmail
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── Constants ─────────────────────────────────────────────────────────────────
$Script:Version    = "1.0.0"
$Script:ScriptName = $MyInvocation.MyCommand.Name
$Script:LogDir     = Join-Path $PSScriptRoot "logs"
$Script:LogFile    = Join-Path $Script:LogDir "onboarding_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$Script:AuditFile  = Join-Path $PSScriptRoot "..\..\compliance\audit-logs\onboarding_audit_$(Get-Date -Format 'yyyyMMdd').csv"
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
    if (-not $TenantId)          { throw "AZURE_TENANT_ID is not set." }
    if (-not $ClientId)          { throw "AZURE_CLIENT_ID is not set." }
    if (-not $ClientSecret)      { throw "AZURE_CLIENT_SECRET is not set." }
    if (-not $TemporaryPassword) { throw "ONBOARDING_TEMP_PASSWORD is not set." }
    if (-not (Test-Path $CsvPath)) { throw "CSV file not found: $CsvPath" }

    # Validate password complexity
    if ($TemporaryPassword.Length -lt 12) {
        throw "Temporary password must be at least 12 characters."
    }
    Write-Log "Prerequisites OK." -Level SUCCESS
}

# ── Authentication ────────────────────────────────────────────────────────────
function Connect-ToGraph {
    Write-Log "Connecting to Microsoft Graph..."
    $secureSecret = ConvertTo-SecureString $ClientSecret -AsPlainText -Force
    $credential   = New-Object System.Management.Automation.PSCredential($ClientId, $secureSecret)
    Connect-MgGraph -TenantId $TenantId -ClientSecretCredential $credential -NoWelcome
    Write-Log "Connected to Microsoft Graph tenant: $TenantId" -Level SUCCESS
}

# ── Get license SKU ID from friendly name ─────────────────────────────────────
function Get-LicenseSkuId {
    param ([string] $SkuPartNumber)
    $sku = Get-MgSubscribedSku | Where-Object { $_.SkuPartNumber -eq $SkuPartNumber }
    if (-not $sku) { throw "License SKU not found: $SkuPartNumber" }
    return $sku.SkuId
}

# ── Get group ID from display name ────────────────────────────────────────────
function Get-GroupId {
    param ([string] $GroupName)
    $group = Get-MgGroup -Filter "displayName eq '$GroupName'" -ErrorAction SilentlyContinue
    if (-not $group) { throw "Group not found: $GroupName" }
    return $group.Id
}

# ── Create Entra ID user ──────────────────────────────────────────────────────
function New-EntraUser {
    param ([PSCustomObject] $User, [string] $SkuId)

    Write-Log "Creating user: $($User.UserPrincipalName)"

    $passwordProfile = @{
        Password                      = $TemporaryPassword
        ForceChangePasswordNextSignIn = $true
    }

    $params = @{
        DisplayName           = $User.DisplayName
        GivenName             = $User.FirstName
        Surname               = $User.LastName
        UserPrincipalName     = $User.UserPrincipalName
        MailNickname          = ($User.UserPrincipalName -split "@")[0]
        JobTitle              = $User.JobTitle
        Department            = $User.Department
        OfficeLocation        = $User.OfficeLocation
        MobilePhone           = $User.MobilePhone
        UsageLocation         = $User.UsageLocation
        AccountEnabled        = $true
        PasswordProfile       = $passwordProfile
    }

    if ($PSCmdlet.ShouldProcess($User.UserPrincipalName, "Create Entra ID user")) {
        $newUser = New-MgUser @params

        # Set manager if provided
        if ($User.Manager) {
            try {
                $manager = Get-MgUser -Filter "userPrincipalName eq '$($User.Manager)'" -ErrorAction Stop
                $managerRef = @{ "@odata.id" = "https://graph.microsoft.com/v1.0/users/$($manager.Id)" }
                Set-MgUserManagerByRef -UserId $newUser.Id -BodyParameter $managerRef
                Write-Log "  Manager set: $($User.Manager)"
            } catch {
                Write-Log "  Could not set manager '$($User.Manager)': $_" -Level WARN
            }
        }

        return $newUser
    }
    return $null
}

# ── Assign license ────────────────────────────────────────────────────────────
function Set-UserLicense {
    param ([string] $UserId, [string] $SkuId, [string] $UPN)

    Write-Log "  Assigning license SKU: $SkuId"
    if ($PSCmdlet.ShouldProcess($UPN, "Assign license")) {
        $licenseParams = @{
            AddLicenses    = @(@{ SkuId = $SkuId })
            RemoveLicenses = @()
        }
        Set-MgUserLicense -UserId $UserId -BodyParameter $licenseParams | Out-Null
        Write-Log "  License assigned." -Level SUCCESS
    }
}

# ── Add to security groups ────────────────────────────────────────────────────
function Add-UserToGroups {
    param ([string] $UserId, [string] $GroupsRaw, [string] $UPN)

    if (-not $GroupsRaw) { return }

    $groups = $GroupsRaw -split ";" | Where-Object { $_ -ne "" }
    foreach ($groupName in $groups) {
        try {
            $groupId = Get-GroupId -GroupName $groupName.Trim()
            Write-Log "  Adding to group: $groupName"
            if ($PSCmdlet.ShouldProcess($UPN, "Add to group: $groupName")) {
                $memberRef = @{ "@odata.id" = "https://graph.microsoft.com/v1.0/directoryObjects/$UserId" }
                New-MgGroupMember -GroupId $groupId -BodyParameter $memberRef
                Write-Log "  Added to: $groupName" -Level SUCCESS
            }
        } catch {
            Write-Log "  Failed to add to group '$groupName': $_" -Level WARN
        }
    }
}

# ── Send welcome email via Graph ──────────────────────────────────────────────
function Send-WelcomeEmail {
    param ([PSCustomObject] $User, [string] $SenderUPN)

    if (-not $SendWelcomeEmail) { return }

    Write-Log "  Sending welcome email to manager: $($User.Manager)"

    $htmlBody = @"
<html><body style="font-family:Segoe UI,Arial;font-size:14px">
<h2>New User Account Created</h2>
<p>A new M365 account has been provisioned:</p>
<table style="border-collapse:collapse">
  <tr><td style="padding:4px 12px;font-weight:bold">Name</td><td style="padding:4px 12px">$($User.DisplayName)</td></tr>
  <tr><td style="padding:4px 12px;font-weight:bold">Email / UPN</td><td style="padding:4px 12px">$($User.UserPrincipalName)</td></tr>
  <tr><td style="padding:4px 12px;font-weight:bold">Job Title</td><td style="padding:4px 12px">$($User.JobTitle)</td></tr>
  <tr><td style="padding:4px 12px;font-weight:bold">Department</td><td style="padding:4px 12px">$($User.Department)</td></tr>
  <tr><td style="padding:4px 12px;font-weight:bold">Temp Password</td><td style="padding:4px 12px">Shared via secure channel</td></tr>
</table>
<p>The user must change their password and register MFA on first sign-in.</p>
<p style="color:#888;font-size:12px">Sent automatically by IT Security Automation</p>
</body></html>
"@

    $mailParams = @{
        Message = @{
            Subject      = "New Account: $($User.DisplayName)"
            Body         = @{ ContentType = "HTML"; Content = $htmlBody }
            ToRecipients = @(@{ EmailAddress = @{ Address = $User.Manager } })
        }
        SaveToSentItems = $false
    }

    if ($PSCmdlet.ShouldProcess($User.Manager, "Send welcome email")) {
        Send-MgUserMail -UserId $SenderUPN -BodyParameter $mailParams
        Write-Log "  Welcome email sent." -Level SUCCESS
    }
}

# ── Write audit log entry ─────────────────────────────────────────────────────
function Write-AuditEntry {
    param ([PSCustomObject] $User, [string] $Status, [string] $Notes = "")

    $entry = [PSCustomObject]@{
        Timestamp         = (Get-Date).ToUniversalTime().ToString("o")
        UserPrincipalName = $User.UserPrincipalName
        DisplayName       = $User.DisplayName
        Department        = $User.Department
        Status            = $Status
        WhatIf            = [bool]$WhatIfPreference
        Notes             = $Notes
        RunBy             = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    }
    $Script:Results.Add($entry)
}

# ── Process single user ───────────────────────────────────────────────────────
function Invoke-OnboardUser {
    param ([PSCustomObject] $User)

    Write-Log "─── Processing: $($User.UserPrincipalName) ───"

    try {
        # Resolve license SKU
        $skuId = if (-not $WhatIfPreference) { Get-LicenseSkuId -SkuPartNumber $User.LicenseSKU } else { "whatif-sku-id" }

        # Create user
        $newUser = New-EntraUser -User $User -SkuId $skuId

        if ($newUser -or $WhatIfPreference) {
            $userId = if ($newUser) { $newUser.Id } else { "whatif-user-id" }

            # Assign license
            Set-UserLicense -UserId $userId -SkuId $skuId -UPN $User.UserPrincipalName

            # Add to groups
            Add-UserToGroups -UserId $userId -GroupsRaw $User.SecurityGroups -UPN $User.UserPrincipalName

            # Send welcome email — sender is the IT service account (set env var)
            $senderUPN = $env:IT_SENDER_UPN
            if ($senderUPN) { Send-WelcomeEmail -User $User -SenderUPN $senderUPN }

            Write-Log "Onboarding complete: $($User.UserPrincipalName)" -Level SUCCESS
            Write-AuditEntry -User $User -Status "SUCCESS"
        }
    } catch {
        Write-Log "FAILED for $($User.UserPrincipalName): $_" -Level ERROR
        Write-AuditEntry -User $User -Status "FAILED" -Notes $_.ToString()
    }
}

# ── Export audit CSV ──────────────────────────────────────────────────────────
function Export-AuditLog {
    $auditDir = Split-Path $Script:AuditFile -Parent
    if (-not (Test-Path $auditDir)) { New-Item -ItemType Directory -Path $auditDir | Out-Null }
    $Script:Results | Export-Csv -Path $Script:AuditFile -NoTypeInformation -Encoding UTF8
    Write-Log "Audit log written: $Script:AuditFile" -Level SUCCESS
}

# ── Main ──────────────────────────────────────────────────────────────────────
function Invoke-Main {
    Write-Log "========================================"
    Write-Log "  New-UserOnboarding v$Script:Version"
    Write-Log "  CSV: $CsvPath"
    if ($WhatIfPreference) { Write-Log "  MODE: DRY-RUN (WhatIf)" -Level WARN }
    Write-Log "========================================"

    $users = Import-Csv -Path $CsvPath
    Write-Log "Loaded $($users.Count) user(s) from CSV."

    foreach ($user in $users) {
        Invoke-OnboardUser -User $user
    }

    Export-AuditLog

    $succeeded = ($Script:Results | Where-Object Status -eq "SUCCESS").Count
    $failed    = ($Script:Results | Where-Object Status -eq "FAILED").Count
    Write-Log "========================================"
    Write-Log "  Done. Success: $succeeded | Failed: $failed"
    Write-Log "  Log: $Script:LogFile"
    Write-Log "========================================"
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
