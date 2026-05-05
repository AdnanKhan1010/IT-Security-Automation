# Runbook: New Employee Onboarding

**Version:** 1.0.0 | **Owner:** IT Security Team | **Review:** Quarterly

---

## Overview

End-to-end process for provisioning a new employee. Combines automated scripts with manual steps that require human judgment.

**Target completion time:** < 2 hours from ticket creation

---

## Pre-requisites

- [ ] Signed employment contract received by HR
- [ ] Line manager has raised an IT ticket with all required details
- [ ] Hardware allocated (laptop serial noted in ticket)
- [ ] CSV row prepared in `docs/templates/template-bulk-users.csv`

---

## Step 1 — Prepare the CSV

Fill in all required fields in the new starters CSV:

```
FirstName, LastName, DisplayName, UserPrincipalName, JobTitle,
Department, Manager, OfficeLocation, UsageLocation, LicenseSKU,
SecurityGroups, MobilePhone
```

**LicenseSKU options:**
- `Microsoft365_E3` — standard staff
- `Microsoft365_E5` — security/IT/executive
- `Microsoft365_F3` — frontline worker

**SecurityGroups** — semicolon-separated, e.g.:
- `IT-Staff;VPN-Users;Intune-Windows`
- `All-Staff;Intune-macOS`

---

## Step 2 — Dry-run the script

```powershell
.\identity\onboarding\New-UserOnboarding.ps1 `
  -CsvPath .\input\new-starters.csv `
  -WhatIf
```

Review output. Confirm:
- Correct UPN format matches company standard
- License SKU exists in tenant
- All group names resolve without error

---

## Step 3 — Run the script

```powershell
.\identity\onboarding\New-UserOnboarding.ps1 `
  -CsvPath .\input\new-starters.csv `
  -SendWelcomeEmail
```

Verify in the audit log: `compliance/audit-logs/onboarding_audit_<date>.csv`

---

## Step 4 — Device preparation

### Windows device
1. Boot to OOBE / re-image via WDS or Autopilot
2. Enrol via Autopilot (Intune) — device appears in Endpoint Manager within 15 min
3. Verify Entra join: `dsregcmd /status` → `AzureAdJoined: YES`
4. Script runs automatically via Intune Platform Script:
   `endpoints/windows/onboarding/windows-onboarding-baseline.ps1`

### macOS device
1. Boot and complete Setup Assistant
2. User signs in with company Apple ID (if applicable) or enrolls via Intune Company Portal
3. MDM profile installs automatically
4. Baseline script runs via Intune Shell Script:
   `endpoints/macos/onboarding/macos-onboarding-baseline.sh`

---

## Step 5 — Verify MFA registration

1. Send user the MFA setup link: `https://aka.ms/mfasetup`
2. Confirm registration within 24 hours
3. Check via: `.\identity\mfa\Get-MFAReport.ps1`

---

## Step 6 — Ticket closure

- [ ] Account visible in Entra ID admin portal
- [ ] License assigned
- [ ] Groups confirmed
- [ ] Device enrolled in Intune
- [ ] MFA registered
- [ ] Audit log entry confirmed
- [ ] Close IT ticket with reference to audit log filename

---

## Rollback

If account was created in error:

```powershell
# Disable immediately
.\identity\offboarding\Remove-UserOffboarding.ps1 `
  -UserPrincipalName bad.account@contoso.com `
  -WhatIf  # dry-run first

.\identity\offboarding\Remove-UserOffboarding.ps1 `
  -UserPrincipalName bad.account@contoso.com
```

---

## Escalation

| Issue | Contact |
|---|---|
| License SKU not available | IT Manager — check license pool |
| Group not found | Active Directory / Entra admin |
| Device not appearing in Intune | Intune administrator |
| MFA not registering after 48h | Security team — check Conditional Access |
