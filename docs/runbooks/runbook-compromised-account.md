# Runbook: Compromised Account Incident Response

**Version:** 1.0.0 | **Owner:** IT Security Team | **Severity:** P1

---

## Overview

Immediate response playbook for a suspected or confirmed compromised M365 / Entra ID account. Complete all Phase 1 steps within **15 minutes** of alert.

---

## Indicators of Compromise

- MDE alert for credential theft or malicious sign-in
- Impossible travel detected in Entra ID sign-in logs
- User reports phishing email clicked / credentials entered
- Unusual mailbox rules or forwarding detected
- FortiAnalyzer alert for C2 communication from device

---

## Phase 1 — Contain (< 15 minutes)

### 1.1 Revoke all sessions immediately

```powershell
# Revoke all active tokens — user is signed out of everything instantly
Invoke-MgInvalidateAllRefreshToken -UserId "upn@contoso.com"
```

### 1.2 Disable the account

```powershell
$user = Get-MgUser -Filter "userPrincipalName eq 'upn@contoso.com'"
Update-MgUser -UserId $user.Id -AccountEnabled $false
```

### 1.3 Isolate the device (if device is known)

```powershell
.\defender\remediation\Invoke-DeviceIsolation.ps1 `
  -Hostname "DEVICE-NAME" `
  -Comment "INC0XXXXX — Account compromise, isolating for investigation" `
  -WhatIf  # remove WhatIf to execute

# Or full isolation if active threat:
.\defender\remediation\Invoke-DeviceIsolation.ps1 `
  -Hostname "DEVICE-NAME" `
  -IsolationType Full `
  -Comment "INC0XXXXX — Active threat, full isolation"
```

### 1.4 Reset MFA methods (if attacker registered their own)

1. Go to Entra ID → Users → [user] → Authentication methods
2. Delete all methods
3. Re-enable account only after identity verified with user
4. Force re-registration: `https://aka.ms/mfasetup`

---

## Phase 2 — Investigate (< 1 hour)

### 2.1 Review sign-in logs

Entra ID → Monitoring → Sign-in logs → Filter by UPN
- Note: IPs, locations, user agents, app targets
- Look for: impossible travel, unfamiliar IPs, legacy auth protocols

### 2.2 Check mailbox for exfiltration rules

```powershell
# Connect to Exchange Online and check for suspicious rules
Connect-ExchangeOnline
Get-InboxRule -Mailbox "upn@contoso.com" | Select-Object Name, Enabled, ForwardTo, DeleteMessage, RedirectTo
```

**Red flags:**
- Rules forwarding to external addresses
- Rules deleting security notifications
- Rules moving items to obscure folders

### 2.3 Run KQL hunting queries

In Microsoft Defender portal → Advanced Hunting:

```kql
// Check for suspicious activity from this account
IdentityLogonEvents
| where AccountUpn == "upn@contoso.com"
| where Timestamp > ago(7d)
| project Timestamp, ActionType, LogonType, IPAddress, Location, Application
| order by Timestamp desc
```

### 2.4 Check FortiAnalyzer for device traffic

Run: `./forti-analyzer/log-parsing/forti-log-parser.sh --logtype threat --hours 24`

Filter output for the device's IP address.

---

## Phase 3 — Remediate

### 3.1 Re-enable account (after investigation complete)

```powershell
Update-MgUser -UserId $user.Id -AccountEnabled $true
```

### 3.2 Force password reset

```powershell
$passProfile = @{
    Password                      = "TempPass$(Get-Random -Max 9999)!"
    ForceChangePasswordNextSignIn = $true
}
Update-MgUser -UserId $user.Id -PasswordProfile $passProfile
```
Deliver new temp password via phone call only — not email.

### 3.3 Remove suspicious mailbox rules

```powershell
Remove-InboxRule -Mailbox "upn@contoso.com" -Identity "SuspiciousRuleName"
```

### 3.4 Unisolate device (after forensics complete)

```powershell
.\defender\remediation\Invoke-DeviceIsolation.ps1 `
  -Hostname "DEVICE-NAME" `
  -Action Unisolate `
  -Comment "INC0XXXXX — Investigation complete, cleared by SOC"
```

---

## Phase 4 — Document & Close

- [ ] Incident ticket updated with full timeline
- [ ] Root cause identified (phishing / MFA fatigue / password spray)
- [ ] User re-educated on phishing awareness
- [ ] If phishing: forward email to `phishing@contoso.com` for block
- [ ] Conditional Access policy reviewed for gaps
- [ ] MDE alert resolved with correct classification
- [ ] Audit log entry added to `compliance/audit-logs/`

---

## Escalation

| Trigger | Action |
|---|---|
| Evidence of data exfiltration | Escalate to CISO + Legal immediately |
| Lateral movement confirmed | Isolate all affected devices, engage IR retainer |
| Multiple accounts compromised | Declare major incident, invoke BCP |
