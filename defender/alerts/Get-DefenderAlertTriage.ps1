<#
.SYNOPSIS
    Retrieves, triages, and auto-assigns Microsoft Defender for Endpoint alerts.

.DESCRIPTION
    Polls the MDE API for active alerts, applies severity-based triage rules,
    auto-assigns high/critical alerts to the security team, updates alert status,
    and sends a Teams webhook notification for critical alerts.

    Designed to run on a schedule (every 15-30 min via Task Scheduler or Azure Automation).

.PARAMETER TenantId
    Entra ID Tenant ID. Defaults to AZURE_TENANT_ID env var.

.PARAMETER ClientId
    App registration Client ID. Defaults to AZURE_CLIENT_ID env var.

.PARAMETER ClientSecret
    App registration Client Secret. Defaults to AZURE_CLIENT_SECRET env var.

.PARAMETER AssignedTo
    UPN of the security analyst to auto-assign High/Critical alerts to.
    Defaults to SECURITY_ANALYST_UPN env var.

.PARAMETER TeamsWebhookUrl
    Teams incoming webhook URL for critical alert notifications.
    Defaults to TEAMS_WEBHOOK_URL env var.

.PARAMETER LookbackHours
    How many hours back to look for new alerts. Default: 1.

.PARAMETER WhatIf
    Dry-run — reports without updating alert status.

.EXAMPLE
    .\Get-DefenderAlertTriage.ps1 -LookbackHours 4 -WhatIf

.EXAMPLE
    .\Get-DefenderAlertTriage.ps1 -LookbackHours 1

.NOTES
    Author:      IT Security Team
    Version:     1.0.0
    Required Graph/MDE permissions (Application):
      - Alert.ReadWrite.All
      - Machine.Read.All
#>

#Requires -Version 7.2

[CmdletBinding(SupportsShouldProcess)]
param (
    [string] $TenantId        = $env:AZURE_TENANT_ID,
    [string] $ClientId        = $env:AZURE_CLIENT_ID,
    [string] $ClientSecret    = $env:AZURE_CLIENT_SECRET,
    [string] $AssignedTo      = $env:SECURITY_ANALYST_UPN,
    [string] $TeamsWebhookUrl = $env:TEAMS_WEBHOOK_URL,
    [int]    $LookbackHours   = 1
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Script:LogDir  = Join-Path $PSScriptRoot "logs"
$Script:LogFile = Join-Path $Script:LogDir "alert-triage_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$Script:MdeBase = "https://api.securitycenter.microsoft.com/api"
$Script:Token   = $null

function Write-Log {
    param ([string]$Message, [ValidateSet("INFO","WARN","ERROR","SUCCESS")][string]$Level = "INFO")
    $ts   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] [$Level] $Message"
    $col  = switch ($Level) { "WARN"{"Yellow"} "ERROR"{"Red"} "SUCCESS"{"Green"} default{"White"} }
    Write-Host $line -ForegroundColor $col
    if (-not (Test-Path $Script:LogDir)) { New-Item -ItemType Directory -Path $Script:LogDir | Out-Null }
    Add-Content $Script:LogFile $line
}

function Get-MdeToken {
    Write-Log "Authenticating to MDE API..."
    $body = @{
        client_id     = $ClientId
        client_secret = $ClientSecret
        scope         = "https://securitycenter.microsoft.com/.default"
        grant_type    = "client_credentials"
    }
    $response = Invoke-RestMethod -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" -Method POST -Body $body
    $Script:Token = $response.access_token
    Write-Log "MDE token acquired." -Level SUCCESS
}

function Invoke-MdeApi {
    param ([string]$Endpoint, [string]$Method = "GET", [hashtable]$Body = $null)
    $headers = @{ Authorization = "Bearer $Script:Token"; "Content-Type" = "application/json" }
    $uri     = "$Script:MdeBase/$Endpoint"
    $params  = @{ Uri = $uri; Method = $Method; Headers = $headers; ErrorAction = "Stop" }
    if ($Body) { $params.Body = ($Body | ConvertTo-Json -Depth 10) }
    return Invoke-RestMethod @params
}

function Get-ActiveAlerts {
    $since  = (Get-Date).ToUniversalTime().AddHours(-$LookbackHours).ToString("o")
    $filter = "alertCreationTime ge $since and status ne 'Resolved'"
    $result = Invoke-MdeApi -Endpoint "alerts?`$filter=$([uri]::EscapeDataString($filter))&`$orderby=severity desc"
    return $result.value
}

function Update-AlertStatus {
    param ([string]$AlertId, [string]$Status, [string]$Classification, [string]$Comment)
    $body = @{
        status         = $Status
        assignedTo     = $AssignedTo
        classification = $Classification
        comment        = $Comment
    }
    if ($PSCmdlet.ShouldProcess($AlertId, "Update alert status to $Status")) {
        Invoke-MdeApi -Endpoint "alerts/$AlertId" -Method "PATCH" -Body $body | Out-Null
    }
}

function Send-CriticalAlertNotification {
    param ([object]$Alert)
    if (-not $TeamsWebhookUrl) { return }

    $severity = $Alert.severity.ToUpper()
    $colour   = switch ($severity) { "HIGH"{"FF8C00"} "CRITICAL"{"FF0000"} default{"0078D4"} }

    $card = @{
        "@type"    = "MessageCard"
        "@context" = "https://schema.org/extensions"
        themeColor = $colour
        summary    = "MDE Alert: $($Alert.title)"
        title      = "🚨 MDE $severity Alert: $($Alert.title)"
        sections   = @(@{
            facts = @(
                @{ name = "Severity";     value = $Alert.severity }
                @{ name = "Category";     value = $Alert.category }
                @{ name = "Device";       value = $Alert.computerDnsName }
                @{ name = "Detection";    value = $Alert.detectionSource }
                @{ name = "Created";      value = $Alert.alertCreationTime }
                @{ name = "Alert ID";     value = $Alert.id }
            )
        })
        potentialAction = @(@{
            "@type" = "OpenUri"
            name    = "View in Defender Portal"
            targets = @(@{ os = "default"; uri = "https://security.microsoft.com/alerts/$($Alert.id)" })
        })
    } | ConvertTo-Json -Depth 10

    try {
        Invoke-RestMethod -Uri $TeamsWebhookUrl -Method POST -ContentType "application/json" -Body $card | Out-Null
        Write-Log "Teams notification sent for alert: $($Alert.id)" -Level SUCCESS
    } catch {
        Write-Log "Teams notification failed: $_" -Level WARN
    }
}

function Invoke-Main {
    Write-Log "════════════════════════════════════════════"
    Write-Log "  Defender Alert Triage  |  Lookback: ${LookbackHours}h"
    if ($WhatIfPreference) { Write-Log "  MODE: DRY-RUN" -Level WARN }
    Write-Log "════════════════════════════════════════════"

    Get-MdeToken
    $alerts = Get-ActiveAlerts

    if (-not $alerts -or $alerts.Count -eq 0) {
        Write-Log "No new alerts in the last $LookbackHours hour(s)." -Level SUCCESS
        return
    }

    Write-Log "Found $($alerts.Count) alert(s) to triage."

    $summary = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Informational = 0 }

    foreach ($alert in $alerts) {
        $sev = $alert.severity
        $summary[$sev] = ($summary[$sev] ?? 0) + 1

        Write-Log "─── Alert: $($alert.id) | $sev | $($alert.title) | $($alert.computerDnsName)"

        switch ($sev) {
            "Critical" {
                Update-AlertStatus -AlertId $alert.id -Status "InProgress" -Classification "TruePositive" -Comment "Auto-triaged: Critical severity — assigned for immediate investigation."
                Send-CriticalAlertNotification -Alert $alert
            }
            "High" {
                Update-AlertStatus -AlertId $alert.id -Status "InProgress" -Classification "TruePositive" -Comment "Auto-triaged: High severity — assigned for investigation."
                Send-CriticalAlertNotification -Alert $alert
            }
            "Medium" {
                Update-AlertStatus -AlertId $alert.id -Status "InProgress" -Classification "Unknown" -Comment "Auto-triaged: Medium severity — queued for review."
            }
            "Low" {
                Update-AlertStatus -AlertId $alert.id -Status "InProgress" -Classification "Unknown" -Comment "Auto-triaged: Low severity — queued for batch review."
            }
            "Informational" {
                Update-AlertStatus -AlertId $alert.id -Status "Resolved" -Classification "InformationalExpectedActivity" -Comment "Auto-resolved: Informational."
            }
        }
        Write-Log "  Triaged: $($alert.id)" -Level SUCCESS
    }

    Write-Log "════════════════════════════════════════════"
    Write-Log "  Summary: Critical=$($summary.Critical) High=$($summary.High) Medium=$($summary.Medium) Low=$($summary.Low)"
    Write-Log "════════════════════════════════════════════"
}

try { Get-MdeToken; Invoke-Main }
catch { Write-Log "Fatal: $_" -Level ERROR; exit 1 }
