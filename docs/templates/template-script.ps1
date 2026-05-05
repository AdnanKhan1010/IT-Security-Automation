<#
.SYNOPSIS
    Short one-line description of what this script does.

.DESCRIPTION
    Longer description. Include:
    - What it automates
    - What APIs / modules it calls
    - Any side effects

.PARAMETER TenantId
    Azure / Entra ID Tenant ID. Defaults to AZURE_TENANT_ID env var.

.PARAMETER ClientId
    App registration Client ID. Defaults to AZURE_CLIENT_ID env var.

.PARAMETER ClientSecret
    App registration Client Secret. Defaults to AZURE_CLIENT_SECRET env var.

.PARAMETER WhatIf
    Dry-run mode. Logs what would happen without making any changes.

.EXAMPLE
    .\template-script.ps1 -WhatIf
    Runs in dry-run mode — no changes made.

.EXAMPLE
    .\template-script.ps1
    Runs with credentials from environment variables.

.NOTES
    Author:       Your Name
    Version:      1.0.0
    Last Updated: YYYY-MM-DD
    Permissions:  List required Graph / MDE / Exchange permissions here
#>

#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication

[CmdletBinding(SupportsShouldProcess)]
param (
    [string] $TenantId     = $env:AZURE_TENANT_ID,
    [string] $ClientId     = $env:AZURE_CLIENT_ID,
    [string] $ClientSecret = $env:AZURE_CLIENT_SECRET
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── Constants ────────────────────────────────────────────────────────────────
$Script:Version   = "1.0.0"
$Script:ScriptName = $MyInvocation.MyCommand.Name
$Script:LogDir    = Join-Path $PSScriptRoot "logs"
$Script:LogFile   = Join-Path $Script:LogDir "$($Script:ScriptName)_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

# ── Logging ──────────────────────────────────────────────────────────────────
function Write-Log {
    param (
        [string] $Message,
        [ValidateSet("INFO","WARN","ERROR","SUCCESS")] [string] $Level = "INFO"
    )
    $timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$timestamp] [$Level] $Message"

    switch ($Level) {
        "WARN"    { Write-Warning $Message }
        "ERROR"   { Write-Error   $Message }
        "SUCCESS" { Write-Host    $line -ForegroundColor Green }
        default   { Write-Host    $line }
    }

    if (-not (Test-Path $Script:LogDir)) {
        New-Item -ItemType Directory -Path $Script:LogDir | Out-Null
    }
    Add-Content -Path $Script:LogFile -Value $line
}

# ── Validation ───────────────────────────────────────────────────────────────
function Assert-Prerequisites {
    if (-not $TenantId)     { throw "AZURE_TENANT_ID is not set." }
    if (-not $ClientId)     { throw "AZURE_CLIENT_ID is not set." }
    if (-not $ClientSecret) { throw "AZURE_CLIENT_SECRET is not set." }
    Write-Log "Prerequisites validated."
}

# ── Authentication ───────────────────────────────────────────────────────────
function Connect-ToGraph {
    Write-Log "Connecting to Microsoft Graph..."
    $secureSecret = ConvertTo-SecureString $ClientSecret -AsPlainText -Force
    $credential   = New-Object System.Management.Automation.PSCredential($ClientId, $secureSecret)

    Connect-MgGraph -TenantId $TenantId -ClientSecretCredential $credential -NoWelcome
    Write-Log "Connected to Graph." -Level SUCCESS
}

# ── Main Logic ───────────────────────────────────────────────────────────────
function Invoke-Main {
    Write-Log "Starting $Script:ScriptName v$Script:Version"

    # TODO: Replace with your actual logic
    if ($PSCmdlet.ShouldProcess("target", "action description")) {
        Write-Log "Performing action..."
        # Your code here
    }

    Write-Log "Completed successfully." -Level SUCCESS
}

# ── Entry Point ──────────────────────────────────────────────────────────────
try {
    Assert-Prerequisites
    Connect-ToGraph
    Invoke-Main
}
catch {
    Write-Log "Fatal error: $_" -Level ERROR
    exit 1
}
finally {
    Disconnect-MgGraph -ErrorAction SilentlyContinue
    Write-Log "Disconnected from Graph. Log: $Script:LogFile"
}
