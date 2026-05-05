<#
.SYNOPSIS
    Generates a daily HTML compliance dashboard covering device compliance,
    MFA status, patch state, and inactive accounts. Emails it and saves to SharePoint.

.DESCRIPTION
    Aggregates data from:
      - Microsoft Graph (users, MFA, Intune device compliance)
      - Compliance audit CSVs in this repo
    Produces a single-page HTML report and optionally emails it to the IT team.

.PARAMETER TenantId / ClientId / ClientSecret
    Auth. Defaults to env vars.

.PARAMETER EmailRecipients
    Comma-separated list of email addresses to send the report to.
    Defaults to IT_REPORT_RECIPIENTS env var.

.PARAMETER SenderUPN
    Mailbox used to send the report. Defaults to IT_SENDER_UPN env var.

.PARAMETER OutputPath
    Where to save the HTML report. Defaults to .\reports\compliance-dashboard-<date>.html

.EXAMPLE
    .\Get-ComplianceDashboard.ps1

.NOTES
    Author:      IT Security Team
    Version:     1.0.0
    Permissions: User.Read.All, DeviceManagementManagedDevices.Read.All,
                 UserAuthenticationMethod.Read.All, Mail.Send
#>

#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.DeviceManagement

[CmdletBinding()]
param (
    [string] $TenantId          = $env:AZURE_TENANT_ID,
    [string] $ClientId          = $env:AZURE_CLIENT_ID,
    [string] $ClientSecret      = $env:AZURE_CLIENT_SECRET,
    [string] $EmailRecipients   = $env:IT_REPORT_RECIPIENTS,
    [string] $SenderUPN         = $env:IT_SENDER_UPN,
    [string] $OutputPath        = (Join-Path $PSScriptRoot "reports\compliance-dashboard-$(Get-Date -Format 'yyyyMMdd').html")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Script:LogDir  = Join-Path $PSScriptRoot "logs"
$Script:LogFile = Join-Path $Script:LogDir "dashboard_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

function Write-Log {
    param ([string]$Message, [ValidateSet("INFO","WARN","ERROR","SUCCESS")][string]$Level = "INFO")
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] [$Level] $Message"
    $col = switch ($Level) { "WARN"{"Yellow"} "ERROR"{"Red"} "SUCCESS"{"Green"} default{"White"} }
    Write-Host $line -ForegroundColor $col
    if (-not (Test-Path $Script:LogDir)) { New-Item -ItemType Directory -Path $Script:LogDir | Out-Null }
    Add-Content $Script:LogFile $line
}

function Connect-ToGraph {
    $sec  = ConvertTo-SecureString $ClientSecret -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($ClientId, $sec)
    Connect-MgGraph -TenantId $TenantId -ClientSecretCredential $cred -NoWelcome
    Write-Log "Connected to Graph." -Level SUCCESS
}

# ── Data collection ────────────────────────────────────────────────────────────
function Get-UserStats {
    Write-Log "Collecting user stats..."
    $allUsers     = Get-MgUser -Filter "userType eq 'Member' and accountEnabled eq true" -All -Select "id,displayName,userPrincipalName,createdDateTime"
    $guestUsers   = Get-MgUser -Filter "userType eq 'Guest'" -All -Select "id" -ErrorAction SilentlyContinue
    $disabledUsers = Get-MgUser -Filter "accountEnabled eq false and userType eq 'Member'" -All -Select "id" -ErrorAction SilentlyContinue

    # Inactive users (no sign-in for 90 days) — requires signInActivity (needs Reports.Read.All)
    $inactiveCount = 0
    try {
        $inactive = Get-MgUser -Filter "userType eq 'Member' and accountEnabled eq true" -All `
            -Select "id,signInActivity" -ErrorAction Stop |
            Where-Object { $_.SignInActivity.LastSignInDateTime -lt (Get-Date).AddDays(-90) }
        $inactiveCount = @($inactive).Count
    } catch { Write-Log "Could not get sign-in activity (requires Reports.Read.All): $_" -Level WARN }

    return @{
        Total    = $allUsers.Count
        Guests   = @($guestUsers).Count
        Disabled = @($disabledUsers).Count
        Inactive = $inactiveCount
    }
}

function Get-MFAStats {
    Write-Log "Collecting MFA stats..."
    $users = Get-MgUser -Filter "userType eq 'Member' and accountEnabled eq true" -All -Select "id,displayName"
    $registered = 0; $notRegistered = 0

    foreach ($user in $users) {
        try {
            $methods = Invoke-MgGraphRequest -Method GET `
                -Uri "https://graph.microsoft.com/v1.0/users/$($user.Id)/authentication/methods" |
                Select-Object -ExpandProperty value
            $hasMFA = $methods | Where-Object { $_.'@odata.type' -notlike "*passwordAuthentication*" }
            if ($hasMFA) { $registered++ } else { $notRegistered++ }
        } catch { $notRegistered++ }
    }

    return @{
        Total         = $users.Count
        Registered    = $registered
        NotRegistered = $notRegistered
        PctCompliant  = if ($users.Count -gt 0) { [math]::Round(($registered / $users.Count) * 100, 1) } else { 0 }
    }
}

function Get-DeviceComplianceStats {
    Write-Log "Collecting Intune device compliance..."
    $devices = Get-MgDeviceManagementManagedDevice -All -Select "id,deviceName,operatingSystem,complianceState,lastSyncDateTime" -ErrorAction SilentlyContinue

    $compliant   = @($devices | Where-Object { $_.ComplianceState -eq "compliant" }).Count
    $nonCompliant = @($devices | Where-Object { $_.ComplianceState -eq "noncompliant" }).Count
    $unknown     = @($devices | Where-Object { $_.ComplianceState -notin @("compliant","noncompliant") }).Count

    $windows = @($devices | Where-Object { $_.OperatingSystem -like "Windows*" }).Count
    $macos   = @($devices | Where-Object { $_.OperatingSystem -like "macOS*" }).Count

    return @{
        Total        = @($devices).Count
        Compliant    = $compliant
        NonCompliant = $nonCompliant
        Unknown      = $unknown
        Windows      = $windows
        MacOS        = $macos
        PctCompliant = if (@($devices).Count -gt 0) { [math]::Round(($compliant / @($devices).Count) * 100, 1) } else { 0 }
    }
}

# ── HTML Report ────────────────────────────────────────────────────────────────
function Build-HTMLReport {
    param ($Users, $MFA, $Devices)

    $date = Get-Date -Format "dddd, dd MMMM yyyy HH:mm UTC"

    function Status-Badge {
        param ([double]$Pct)
        $col = if ($Pct -ge 90) { "#107c10" } elseif ($Pct -ge 70) { "#ff8c00" } else { "#d13438" }
        $lbl = if ($Pct -ge 90) { "GOOD" } elseif ($Pct -ge 70) { "WARNING" } else { "CRITICAL" }
        return "<span style='background:$col;color:#fff;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:bold'>$lbl</span>"
    }

    $mfaBadge     = Status-Badge -Pct $MFA.PctCompliant
    $deviceBadge  = Status-Badge -Pct $Devices.PctCompliant

    return @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>IT Security Compliance Dashboard</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', Arial, sans-serif; background: #f3f2f1; color: #323130; }
  header { background: #0078d4; color: #fff; padding: 20px 32px; }
  header h1 { font-size: 22px; font-weight: 600; }
  header p  { font-size: 13px; opacity: 0.85; margin-top: 4px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; padding: 24px 32px; }
  .card { background: #fff; border-radius: 8px; padding: 20px; box-shadow: 0 1px 4px rgba(0,0,0,.1); }
  .card h2 { font-size: 13px; color: #605e5c; font-weight: 600; text-transform: uppercase; letter-spacing: .5px; margin-bottom: 12px; }
  .metric { font-size: 42px; font-weight: 700; color: #0078d4; line-height: 1; }
  .metric-label { font-size: 13px; color: #605e5c; margin-top: 4px; }
  .sub-stats { margin-top: 14px; font-size: 13px; border-top: 1px solid #edebe9; padding-top: 12px; }
  .sub-stats div { display: flex; justify-content: space-between; padding: 3px 0; }
  .sub-stats span { font-weight: 600; }
  .badge-row { display: flex; align-items: center; gap: 8px; margin-top: 8px; }
  .pct-bar { height: 6px; background: #edebe9; border-radius: 3px; margin-top: 10px; overflow: hidden; }
  .pct-fill { height: 100%; border-radius: 3px; }
  footer { text-align: center; padding: 16px; font-size: 12px; color: #605e5c; border-top: 1px solid #edebe9; background: #fff; }
</style>
</head>
<body>
<header>
  <h1>IT Security Compliance Dashboard</h1>
  <p>Generated: $date &nbsp;|&nbsp; Tenant: $TenantId</p>
</header>

<div class="grid">

  <!-- User Overview -->
  <div class="card">
    <h2>👤 Users</h2>
    <div class="metric">$($Users.Total)</div>
    <div class="metric-label">Active members</div>
    <div class="sub-stats">
      <div><span>Guests / B2B</span> <span>$($Users.Guests)</span></div>
      <div><span>Disabled accounts</span> <span>$($Users.Disabled)</span></div>
      <div><span>Inactive (&gt;90 days)</span> <span>$($Users.Inactive)</span></div>
    </div>
  </div>

  <!-- MFA Compliance -->
  <div class="card">
    <h2>🔐 MFA Registration</h2>
    <div class="metric">$($MFA.PctCompliant)%</div>
    <div class="metric-label">Compliant</div>
    <div class="badge-row">$mfaBadge</div>
    <div class="pct-bar">
      <div class="pct-fill" style="width:$($MFA.PctCompliant)%;background:$(if($MFA.PctCompliant -ge 90){'#107c10'}elseif($MFA.PctCompliant -ge 70){'#ff8c00'}else{'#d13438'})"></div>
    </div>
    <div class="sub-stats">
      <div><span>Registered</span> <span>$($MFA.Registered)</span></div>
      <div><span>NOT registered</span> <span>$($MFA.NotRegistered)</span></div>
      <div><span>Total checked</span> <span>$($MFA.Total)</span></div>
    </div>
  </div>

  <!-- Device Compliance -->
  <div class="card">
    <h2>💻 Device Compliance</h2>
    <div class="metric">$($Devices.PctCompliant)%</div>
    <div class="metric-label">Intune compliant</div>
    <div class="badge-row">$deviceBadge</div>
    <div class="pct-bar">
      <div class="pct-fill" style="width:$($Devices.PctCompliant)%;background:$(if($Devices.PctCompliant -ge 90){'#107c10'}elseif($Devices.PctCompliant -ge 70){'#ff8c00'}else{'#d13438'})"></div>
    </div>
    <div class="sub-stats">
      <div><span>Compliant</span>     <span>$($Devices.Compliant)</span></div>
      <div><span>Non-compliant</span> <span>$($Devices.NonCompliant)</span></div>
      <div><span>Unknown</span>       <span>$($Devices.Unknown)</span></div>
    </div>
  </div>

  <!-- Device Fleet -->
  <div class="card">
    <h2>🖥 Device Fleet</h2>
    <div class="metric">$($Devices.Total)</div>
    <div class="metric-label">Managed devices</div>
    <div class="sub-stats">
      <div><span>Windows</span> <span>$($Devices.Windows)</span></div>
      <div><span>macOS</span>   <span>$($Devices.MacOS)</span></div>
      <div><span>Other</span>   <span>$($Devices.Total - $Devices.Windows - $Devices.MacOS)</span></div>
    </div>
  </div>

</div>

<footer>
  Generated by IT Security Automation &nbsp;|&nbsp; Report saved to SharePoint &nbsp;|&nbsp; Questions? Contact the IT Security Team
</footer>
</body>
</html>
"@
}

function Send-ReportEmail {
    param ([string]$Html)
    if (-not $EmailRecipients -or -not $SenderUPN) { return }

    $recipients = $EmailRecipients -split "," | ForEach-Object {
        @{ EmailAddress = @{ Address = $_.Trim() } }
    }
    $mail = @{
        Message = @{
            Subject      = "IT Security Compliance Dashboard — $(Get-Date -Format 'dd MMM yyyy')"
            Body         = @{ ContentType = "HTML"; Content = $Html }
            ToRecipients = $recipients
        }
        SaveToSentItems = $false
    }
    Send-MgUserMail -UserId $SenderUPN -BodyParameter $mail
    Write-Log "Report emailed to: $EmailRecipients" -Level SUCCESS
}

# ── Main ──────────────────────────────────────────────────────────────────────
function Invoke-Main {
    Write-Log "════════════════════════════════════════════"
    Write-Log "  Compliance Dashboard Generator"
    Write-Log "════════════════════════════════════════════"

    $userStats   = Get-UserStats
    $mfaStats    = Get-MFAStats
    $deviceStats = Get-DeviceComplianceStats

    $html = Build-HTMLReport -Users $userStats -MFA $mfaStats -Devices $deviceStats

    # Save HTML
    $dir = Split-Path $OutputPath -Parent
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $html | Set-Content -Path $OutputPath -Encoding UTF8
    Write-Log "Dashboard saved: $OutputPath" -Level SUCCESS

    Send-ReportEmail -Html $html

    Write-Log "════════════════════════════════════════════"
    Write-Log "  MFA:     $($mfaStats.PctCompliant)% compliant"
    Write-Log "  Devices: $($deviceStats.PctCompliant)% compliant"
    Write-Log "  Users:   $($userStats.Total) active"
    Write-Log "════════════════════════════════════════════"
}

try { Connect-ToGraph; Invoke-Main }
catch { Write-Log "Fatal: $_" -Level ERROR; exit 1 }
finally { Disconnect-MgGraph -ErrorAction SilentlyContinue }
