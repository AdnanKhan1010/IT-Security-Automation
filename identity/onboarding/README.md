# identity/onboarding/

## Scripts

| Script | Platform | Description |
|---|---|---|
| `New-UserOnboarding.ps1` | PowerShell | Full M365 + Entra ID + Intune user provisioning from CSV |

## Usage

```powershell
# Dry-run first — always
.\New-UserOnboarding.ps1 -CsvPath .\input\new-starters.csv -WhatIf

# Full run with welcome emails
.\New-UserOnboarding.ps1 -CsvPath .\input\new-starters.csv -SendWelcomeEmail
```

## Required env vars
```
AZURE_TENANT_ID
AZURE_CLIENT_ID
AZURE_CLIENT_SECRET
ONBOARDING_TEMP_PASSWORD   # min 12 chars, shared via secure channel
IT_SENDER_UPN              # mailbox used to send welcome emails
```

## CSV format
See `docs/templates/template-bulk-users.csv`

## What it does
1. Creates Entra ID account with full profile
2. Assigns M365 license by SKU name
3. Sets manager relationship
4. Adds to security groups (semicolon-separated in CSV)
5. Forces password change + MFA registration on first login
6. Sends welcome email to manager
7. Writes audit log to `compliance/audit-logs/`
