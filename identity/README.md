# identity/

End-to-end **user lifecycle automation** — onboarding, offboarding, MFA enforcement, and Conditional Access policy management. These are the highest-impact scripts in the repo for a 1000+ endpoint environment.

## Subfolders

| Folder | Purpose |
|---|---|
| `onboarding/` | New user creation: M365, Entra ID, license, groups, device prep |
| `offboarding/` | User termination: disable account, revoke sessions, wipe devices, export mailbox |
| `mfa/` | MFA registration enforcement, report on non-registered users, nudge emails |
| `conditional-access/` | Audit, export, and update Conditional Access policies via Graph API |

## Onboarding Flow (automated)

```
CSV input
  → Create Entra ID user
  → Assign M365 license
  → Add to security groups
  → Set manager / department / location
  → Add to Intune device group
  → Send welcome email with temp password
  → Log to audit CSV
```

## Offboarding Flow (automated)

```
CSV input (or single UPN)
  → Disable Entra ID account
  → Revoke all active sessions & tokens
  → Remove M365 licenses (free up seats)
  → Convert mailbox to shared (or export to PST)
  → Remove from all groups
  → Trigger Intune remote wipe on assigned devices
  → Set out-of-office message
  → Log to audit CSV
```

## Notes

- All lifecycle scripts write a timestamped audit log to `compliance/audit-logs/`
- Offboarding scripts support a **grace period** flag — disable without wipe for N days
- MFA scripts use the Graph `authenticationMethods` API (requires `UserAuthenticationMethod.ReadWrite.All`)
