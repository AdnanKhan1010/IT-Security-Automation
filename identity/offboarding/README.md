# identity/offboarding/

## Scripts

| Script | Platform | Description |
|---|---|---|
| `Remove-UserOffboarding.ps1` | PowerShell | Full M365 + Entra ID + Intune user termination |

## Usage

```powershell
# Single user — dry-run first
.\Remove-UserOffboarding.ps1 -UserPrincipalName john.smith@contoso.com -WhatIf

# Single user — full run
.\Remove-UserOffboarding.ps1 -UserPrincipalName john.smith@contoso.com

# Bulk from CSV
.\Remove-UserOffboarding.ps1 -CsvPath .\input\leavers-march.csv -WhatIf
.\Remove-UserOffboarding.ps1 -CsvPath .\input\leavers-march.csv
```

## Required env vars
```
AZURE_TENANT_ID
AZURE_CLIENT_ID
AZURE_CLIENT_SECRET
```

## CSV format
See `docs/templates/template-offboarding.csv`

## What it does (in order)
1. Disables Entra ID account
2. Revokes all active sessions and refresh tokens (immediate effect)
3. Removes all M365 licenses (frees up seats)
4. Sets out-of-office auto-reply
5. Removes from all security and M365 groups
6. Triggers Intune retire/wipe on assigned devices (respects grace period)
7. Transfers OneDrive access to manager
8. Writes audit log to `compliance/audit-logs/`

## Grace period
Set `GracePeriodDays` in CSV to delay device wipe N days after `LastWorkingDay`.
Account is disabled immediately regardless of grace period.

## ⚠️ Important
- Always run with `-WhatIf` first and review output before executing
- Device wipe via `Invoke-MgRetireDeviceManagementManagedDevice` is a **corporate wipe** (removes company data, keeps personal data on BYOD)
- For full wipe of corporate-owned devices, replace `Retire` with `Wipe` in the script
