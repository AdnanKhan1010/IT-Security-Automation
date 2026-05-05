<#
.SYNOPSIS
    Isolates or unisolates a device in Microsoft Defender for Endpoint.

.DESCRIPTION
    Triggers network isolation on a compromised device via the MDE API.
    Can target by machine ID, hostname, or device UPN.
    Supports full isolation (no network) or selective isolation (allow MDE traffic).

    Use for incident response when a device is confirmed or suspected compromised.

.PARAMETER MachineId
    MDE machine ID (preferred). Get from alert or Get-DefenderAlertTriage output.

.PARAMETER Hostname
    Device hostname — script resolves to machine ID automatically.

.PARAMETER Action
    Isolate or Unisolate. Default: Isolate.

.PARAMETER IsolationType
    Full (no network) or Selective (MDE telemetry only). Default: Selective.

.PARAMETER Comment
    Mandatory comment for audit trail. Include ticket number.

.PARAMETER TenantId / ClientId / ClientSecret
    Auth. Default to env vars.

.EXAMPLE
    .\Invoke-DeviceIsolation.ps1 -Hostname DESKTOP-ABC123 -Comment "INC0099 - Ransomware suspected" -WhatIf

.EXAMPLE
    .\Invoke-DeviceIsolation.ps1 -Hostname DESKTOP-ABC123 -Comment "INC0099 - Ransomware suspected"

.EXAMPLE
    .\Invoke-DeviceIsolation.ps1 -Hostname DESKTOP-ABC123 -Action Unisolate -Comment "INC0099 - Cleared by SOC"

.NOTES
    Author:      IT Security Team
    Version:     1.0.0
    Permissions: Machine.Isolate (Application)
#>

#Requires -Version 7.2

[CmdletBinding(SupportsShouldProcess)]
param (
    [Parameter(ParameterSetName = "ById")]
    [string] $MachineId,

    [Parameter(ParameterSetName = "ByHostname")]
    [string] $Hostname,

    [ValidateSet("Isolate","Unisolate")] [string] $Action = "Isolate",
    [ValidateSet("Full","Selective")]    [string] $IsolationType = "Selective",

    [Parameter(Mandatory)]
    [string] $Comment,

    [string] $TenantId     = $env:AZURE_TENANT_ID,
    [string] $ClientId     = $env:AZURE_CLIENT_ID,
    [string] $ClientSecret = $env:AZURE_CLIENT_SECRET
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Script:LogDir  = Join-Path $PSScriptRoot "logs"
$Script:LogFile = Join-Path $Script:LogDir "isolation_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$Script:MdeBase = "https://api.securitycenter.microsoft.com/api"
$Script:Token   = $null

function Write-Log {
    param ([string]$Message, [ValidateSet("INFO","WARN","ERROR","SUCCESS")][string]$Level = "INFO")
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] [$Level] $Message"
    $col = switch ($Level) { "WARN"{"Yellow"} "ERROR"{"Red"} "SUCCESS"{"Green"} default{"White"} }
    Write-Host $line -ForegroundColor $col
    if (-not (Test-Path $Script:LogDir)) { New-Item -ItemType Directory -Path $Script:LogDir | Out-Null }
    Add-Content $Script:LogFile $line
}

function Get-MdeToken {
    $body = @{
        client_id     = $ClientId
        client_secret = $ClientSecret
        scope         = "https://securitycenter.microsoft.com/.default"
        grant_type    = "client_credentials"
    }
    $r = Invoke-RestMethod -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" -Method POST -Body $body
    $Script:Token = $r.access_token
}

function Invoke-MdeApi {
    param ([string]$Endpoint, [string]$Method = "GET", [hashtable]$Body = $null)
    $headers = @{ Authorization = "Bearer $Script:Token"; "Content-Type" = "application/json" }
    $params  = @{ Uri = "$Script:MdeBase/$Endpoint"; Method = $Method; Headers = $headers }
    if ($Body) { $params.Body = ($Body | ConvertTo-Json) }
    return Invoke-RestMethod @params
}

function Resolve-MachineId {
    param ([string]$Name)
    Write-Log "Resolving machine ID for hostname: $Name"
    $result = Invoke-MdeApi -Endpoint "machines?`$filter=computerDnsName eq '$Name'"
    if (-not $result.value -or $result.value.Count -eq 0) { throw "No machine found with hostname: $Name" }
    if ($result.value.Count -gt 1) { Write-Log "Multiple machines found — using most recently seen." -Level WARN }
    $machine = $result.value | Sort-Object lastSeen -Descending | Select-Object -First 1
    Write-Log "Resolved: $($machine.id) (Last seen: $($machine.lastSeen))"
    return $machine.id
}

function Invoke-Main {
    Write-Log "════════════════════════════════════════════"
    Write-Log "  Device Isolation  |  Action: $Action"
    Write-Log "  Comment: $Comment"
    if ($WhatIfPreference) { Write-Log "  MODE: DRY-RUN" -Level WARN }
    Write-Log "════════════════════════════════════════════"

    Get-MdeToken

    $targetId = if ($MachineId) { $MachineId } else { Resolve-MachineId -Name $Hostname }
    $targetName = $Hostname ?? $MachineId

    if ($Action -eq "Isolate") {
        Write-Log "Isolating device: $targetName ($targetId) | Type: $IsolationType" -Level WARN
        $body = @{ Comment = $Comment; IsolationType = $IsolationType }
        if ($PSCmdlet.ShouldProcess($targetName, "$IsolationType isolation")) {
            $result = Invoke-MdeApi -Endpoint "machines/$targetId/isolate" -Method POST -Body $body
            Write-Log "Isolation action submitted. Status: $($result.status) | Action ID: $($result.id)" -Level SUCCESS
        }
    } else {
        Write-Log "Unisolating device: $targetName ($targetId)"
        $body = @{ Comment = $Comment }
        if ($PSCmdlet.ShouldProcess($targetName, "Unisolate")) {
            $result = Invoke-MdeApi -Endpoint "machines/$targetId/unisolate" -Method POST -Body $body
            Write-Log "Unisolation action submitted. Status: $($result.status) | Action ID: $($result.id)" -Level SUCCESS
        }
    }

    Write-Log "Log: $Script:LogFile"
}

try { Invoke-Main }
catch { Write-Log "Fatal: $_" -Level ERROR; exit 1 }
