<#
.SYNOPSIS
    Reports on MFA registration status across the tenant and optionally sends
    nudge emails to users who have not registered.

.DESCRIPTION
    Queries the Microsoft Graph authenticationMethods API to determine which
    users have registered at least one strong MFA method (Authenticator app,
    FIDO2, phone, etc.) and which have not.

    Outputs:
      - Console summary table
      - CSV report saved to compliance/dashboards/
      - Optional nudge emails to non-registered users
      - Optional Teams webhook alert if non-compliance exceeds threshold

.PARAMETER TenantId
    Entra ID Tenant ID. Defaults to AZURE_TENANT_ID env var.

.PARAMETER ClientId
    App registration Client ID. Defaults to AZURE_CLIENT_ID env var.

.PARAMETER ClientSecret
    App registration Client Secret. Defaults to AZURE_CLIENT_SECRET env var.

.PARAMETER SendNudgeEmails
    If set, sends a reminder email to each user without MFA registered.

.PARAMETER SenderUPN
    UPN of the mailbox used to send nudge emails. Defaults to IT_SENDER_UPN env var.

.PARAMETER TeamsWebhookUrl
    Optional Teams incoming webhook URL. Alert posted if non-compliance > Threshold.
    Defaults to TEAMS_WEBHOOK_URL env var.

.PARAMETER Threshold
    Non-compliance percentage that triggers a Teams alert. Default: 10 (10%).

.PARAMETER ExcludeGuests
    Excludes guest / B2B accounts from the report.

.EXAMPLE
    .\Get-MFAReport.ps1 -ExcludeGuests
    Report only, no emails, exclude guests.

.EXAMPLE
    .\Get-MFAReport.ps1 -SendNudgeEmails -SenderUPN it@contoso.com -ExcludeGuests
    Report + nudge emails to non-registered users.

.NOTES
    Author:      IT Security Team
    Version:     1.0.0
    Last Updated: 2025-01-01

    Required Graph API permissions (Application):
      - UserAuthenticationMethod.Read.All
      - User.Read.All
      - Mail.Send           (for nudge emails)
      - Reports.Read.All
#>

#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Reports

[CmdletBinding()]
param (
    [string] $TenantId       = $env:AZURE_TENANT_ID,
    [string] $ClientId       = $env:AZURE_CLIENT_ID,
    [string] $ClientSecret   = $env:AZURE_CLIENT_SECRET,
    [switch] $SendNudgeEmails,
    [string] $SenderUPN      = $env:IT_SENDER_UPN,
    [string] $TeamsWebhookUrl = $env:TEAMS_WEBHOOK_URL,
    [int]    $Threshold      = 10,
    [switch] $ExcludeGuests
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── Constants ─────────────────────────────────────────────────────────────────
$Script:Version     = "1.0.0"
$Script:LogDir      = Join-Path $PSScriptRoot "logs"
$Script:LogFile     = Join-Path $Script:LogDir "mfa-report_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$Script:ReportDir   = Join-Path $PSScriptRoot "..\..\compliance\dashboards"
$Script:ReportFile  = Join-Path $Script:ReportDir "mfa-status_$(Get-Date -Format 'yyyyMMdd').csv"

# Strong MFA method types (excludes SMS / voice which are weaker)
$Script:StrongMethods = @(
    "microsoftAuthenticatorAuthenticationMethod"
    "fido2AuthenticationMethod"
    "windowsHelloForBusinessAuthenticationMethod"
    "softwareOathAuthenticationMethod"
)

# ── Logging ───────────────────────────────────────────────────────────────────
function Write-Log {
    param ([string] $Message, [ValidateSet("INFO","WARN","ERROR","SUCCESS")] [string] $Level = "INFO")
    $ts   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] [$Level] $Message"
    $col  = switch ($Level) { "WARN"{"Yellow"} "ERROR"{"Red"} "SUCCESS"{"Green"} default{"White"} }
    Write-Host $line -ForegroundColor $col
    if (-not (Test-Path $Script:LogDir)) { New-Item -ItemType Directory -Path $Script:LogDir | Out-Null }
    Add-Content -Path $Script:LogFile -Value $line
}

# ── Auth ──────────────────────────────────────────────────────────────────────
function Connect-ToGraph {
    Write-Log "Connecting to Microsoft Graph..."
    $sec  = ConvertTo-SecureString $ClientSecret -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($ClientId, $sec)
    Connect-MgGraph -TenantId $TenantId -ClientSecretCredential $cred -NoWelcome
    Write-Log "Connected." -Level SUCCESS
}

# ── Get all users ─────────────────────────────────────────────────────────────
function Get-AllUsers {
    Write-Log "Fetching all users..."
    $filter = if ($ExcludeGuests) { "userType eq 'Member'" } else { $null }
    $params = @{
        All      = $true
        Select   = "id,displayName,userPrincipalName,department,jobTitle,accountEnabled,createdDateTime,userType"
    }
    if ($filter) { $params.Filter = $filter }
    $users = Get-MgUser @params | Where-Object { $_.AccountEnabled -eq $true }
    Write-Log "Found $($users.Count) active user(s)."
    return $users
}

# ── Check MFA methods for a user ──────────────────────────────────────────────
function Get-UserMFAStatus {
    param ([string] $UserId, [string] $UPN)
    try {
        $methods = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/users/$UserId/authentication/methods" |
            Select-Object -ExpandProperty value

        $strongRegistered = $methods | Where-Object {
            $_.'@odata.type' -replace '#microsoft.graph.', '' + 'AuthenticationMethod' -in $Script:StrongMethods -or
            $Script:StrongMethods | ForEach-Object { $methods.'@odata.type' -like "*$_*" }
        }

        # Simpler approach — check odata type directly
        $hasStrong = $methods | Where-Object {
            $type = $_.'@odata.type'
            $Script:StrongMethods | Where-Object { $type -like "*$_*" }
        }

        return @{
            HasMFA      = ($hasStrong.Count -gt 0)
            MethodCount = $methods.Count
            Methods     = ($methods.'@odata.type' -replace '#microsoft.graph.', '' -join '; ')
        }
    } catch {
        Write-Log "  Could not retrieve methods for $UPN : $_" -Level WARN
        return @{ HasMFA = $false; MethodCount = 0; Methods = "ERROR: $_" }
    }
}

# ── Send nudge email ──────────────────────────────────────────────────────────
function Send-MFANudge {
    param ([string] $UserUPN, [string] $DisplayName)

    if (-not $SendNudgeEmails -or -not $SenderUPN) { return }

    $html = @"
<html><body style="font-family:Segoe UI,Arial;font-size:14px;max-width:600px">
<h2 style="color:#0078d4">Action Required: Set Up Multi-Factor Authentication</h2>
<p>Hi $DisplayName,</p>
<p>Our records show that you have not yet registered Multi-Factor Authentication (MFA) for your corporate account.</p>
<p><strong>MFA is mandatory for all staff</strong> and protects your account from unauthorised access.</p>
<p>Please register now by visiting:</p>
<p style="text-align:center">
  <a href="https://aka.ms/mfasetup" style="background:#0078d4;color:#fff;padding:12px 24px;text-decoration:none;border-radius:4px;font-weight:bold">
    Set Up MFA Now
  </a>
</p>
<p>It takes less than 5 minutes. We recommend the <strong>Microsoft Authenticator app</strong>.</p>
<p>If you need help, contact the IT helpdesk.</p>
<p style="color:#888;font-size:12px">This is an automated reminder from IT Security.</p>
</body></html>
"@

    $mail = @{
        Message = @{
            Subject      = "Action Required: Set Up MFA for Your Corporate Account"
            Body         = @{ ContentType = "HTML"; Content = $html }
            ToRecipients = @(@{ EmailAddress = @{ Address = $UserUPN } })
        }
        SaveToSentItems = $false
    }

    try {
        Send-MgUserMail -UserId $SenderUPN -BodyParameter $mail
        Write-Log "  Nudge email sent to: $UserUPN" -Level SUCCESS
    } catch {
        Write-Log "  Failed to send nudge to $UserUPN : $_" -Level WARN
    }
}

# ── Teams webhook alert ───────────────────────────────────────────────────────
function Send-TeamsAlert {
    param ([int] $Total, [int] $NonCompliant, [double] $Percent)

    if (-not $TeamsWebhookUrl) { return }
    if ($Percent -lt $Threshold) { return }

    Write-Log "Non-compliance ($([math]::Round($Percent,1))%) exceeds threshold ($Threshold%). Sending Teams alert..." -Level WARN

    $card = @{
        "@type"      = "MessageCard"
        "@context"   = "https://schema.org/extensions"
        summary      = "MFA Non-Compliance Alert"
        themeColor   = "FF0000"
        title        = "⚠️ MFA Non-Compliance Alert"
        text         = "**$NonCompliant out of $Total** users ($([math]::Round($Percent,1))%) have not registered MFA. Threshold: $Threshold%."
        potentialAction = @(@{
            "@type" = "OpenUri"
            name    = "View Report"
            targets = @(@{ os = "default"; uri = "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade" })
        })
    } | ConvertTo-Json -Depth 10

    try {
        Invoke-RestMethod -Uri $TeamsWebhookUrl -Method POST -ContentType "application/json" -Body $card | Out-Null
        Write-Log "Teams alert sent." -Level SUCCESS
    } catch {
        Write-Log "Teams alert failed: $_" -Level WARN
    }
}

# ── Main ──────────────────────────────────────────────────────────────────────
function Invoke-Main {
    Write-Log "════════════════════════════════════════════"
    Write-Log "  Get-MFAReport v$Script:Version"
    Write-Log "  ExcludeGuests: $ExcludeGuests"
    Write-Log "════════════════════════════════════════════"

    $users   = Get-AllUsers
    $report  = [System.Collections.Generic.List[PSObject]]::new()
    $counter = 0

    foreach ($user in $users) {
        $counter++
        Write-Progress -Activity "Checking MFA status" -Status "$($user.UserPrincipalName)" `
            -PercentComplete (($counter / $users.Count) * 100)

        $mfa = Get-UserMFAStatus -UserId $user.Id -UPN $user.UserPrincipalName

        $row = [PSCustomObject]@{
            DisplayName       = $user.DisplayName
            UserPrincipalName = $user.UserPrincipalName
            Department        = $user.Department
            JobTitle          = $user.JobTitle
            UserType          = $user.UserType
            AccountCreated    = $user.CreatedDateTime
            MFARegistered     = $mfa.HasMFA
            MethodCount       = $mfa.MethodCount
            Methods           = $mfa.Methods
            ReportDate        = (Get-Date -Format "yyyy-MM-dd")
        }
        $report.Add($row)

        if (-not $mfa.HasMFA) {
            Send-MFANudge -UserUPN $user.UserPrincipalName -DisplayName $user.DisplayName
        }
    }
    Write-Progress -Activity "Checking MFA status" -Completed

    # Save report
    if (-not (Test-Path $Script:ReportDir)) { New-Item -ItemType Directory -Path $Script:ReportDir | Out-Null }
    $report | Export-Csv -Path $Script:ReportFile -NoTypeInformation -Encoding UTF8
    Write-Log "Report saved: $Script:ReportFile" -Level SUCCESS

    # Summary
    $total        = $report.Count
    $registered   = ($report | Where-Object MFARegistered -eq $true).Count
    $notRegistered = $total - $registered
    $pctCompliant = if ($total -gt 0) { [math]::Round(($registered / $total) * 100, 1) } else { 0 }
    $pctNon       = 100 - $pctCompliant

    Write-Log "════════════════════════════════════════════"
    Write-Log "  SUMMARY"
    Write-Log "  Total active users  : $total"
    Write-Log "  MFA registered      : $registered ($pctCompliant%)"
    Write-Log "  NOT registered      : $notRegistered ($pctNon%)"
    Write-Log "════════════════════════════════════════════"

    # Console table of non-compliant users
    if ($notRegistered -gt 0) {
        Write-Host "`nUsers WITHOUT MFA registered:" -ForegroundColor Yellow
        $report | Where-Object MFARegistered -eq $false |
            Select-Object DisplayName, UserPrincipalName, Department |
            Format-Table -AutoSize
    }

    Send-TeamsAlert -Total $total -NonCompliant $notRegistered -Percent $pctNon
}

# ── Entry Point ───────────────────────────────────────────────────────────────
try {
    if (-not $TenantId -or -not $ClientId -or -not $ClientSecret) {
        throw "Azure credentials not set. Ensure AZURE_TENANT_ID, AZURE_CLIENT_ID, and AZURE_CLIENT_SECRET env vars are configured."
    }
    Connect-ToGraph
    Invoke-Main
} catch {
    Write-Log "Fatal: $_" -Level ERROR
    exit 1
} finally {
    Disconnect-MgGraph -ErrorAction SilentlyContinue
}
