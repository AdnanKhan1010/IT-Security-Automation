# Changelog

All notable changes to this repository will be documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [1.0.0] - 2025-01-01

### Phase 5 — Runbooks & Documentation
- Added `docs/runbooks/runbook-new-employee.md` — end-to-end new starter playbook
- Added `docs/runbooks/runbook-compromised-account.md` — P1 incident response playbook

### Phase 4 — Compliance & Patching
- Added `endpoints/windows/patching/windows-patch-compliance.ps1` — Intune Proactive Remediation detect + remediate for Windows Update
- Added `endpoints/macos/patching/macos-patch-compliance.sh` — softwareupdate + Homebrew patch automation
- Added `endpoints/windows/compliance/windows-compliance-check.ps1` — 12-control CIS/Intune compliance check
- Added `endpoints/macos/compliance/macos-compliance-check.sh` — 10-control CIS macOS compliance check
- Added `compliance/dashboards/Get-ComplianceDashboard.ps1` — HTML compliance dashboard (users, MFA, devices) with email delivery

### Phase 3 — Security Monitoring
- Added `defender/alerts/Get-DefenderAlertTriage.ps1` — MDE alert poller with severity-based auto-triage and Teams notifications
- Added `defender/remediation/Invoke-DeviceIsolation.ps1` — Device isolation/unisolation via MDE API
- Added `defender/hunting/hunt-suspicious-powershell.kql` — KQL: encoded PS, AMSI bypass, download cradles
- Added `defender/hunting/hunt-lateral-movement.kql` — KQL: PsExec, WMI lateral movement, SMB admin shares
- Added `forti-analyzer/log-parsing/forti-log-parser.sh` — FortiAnalyzer JSON-RPC log pull with severity + type filtering
- Added `forti-analyzer/alerting/forti-threshold-alert.sh` — Threshold alerting for auth failures, IPS events, FW blocks, DNS C2 hits

### Phase 2 — User Lifecycle & Endpoint Baselines
- Added `identity/onboarding/New-UserOnboarding.ps1` — Full M365 + Entra ID + Intune user provisioning from CSV
- Added `identity/offboarding/Remove-UserOffboarding.ps1` — Full user termination (disable, revoke, wipe, license removal, OOO)
- Added `identity/mfa/Get-MFAReport.ps1` — MFA registration report with nudge emails and Teams alerting
- Added `endpoints/windows/onboarding/windows-onboarding-baseline.ps1` — Windows device security baseline (9 controls)
- Added `endpoints/macos/onboarding/macos-onboarding-baseline.sh` — macOS device security baseline (8 controls + Graph reporting)

### Phase 1 — Repository Foundation
- Initialised full repository structure (30+ folders)
- Added root `README.md` with stack, conventions, auth setup, getting started
- Added `.gitignore` for PowerShell, Bash, secrets, logs, PII exports
- Added `.github/workflows/lint.yml` — GitHub Actions CI (PSScriptAnalyzer + ShellCheck)
- Added `docs/templates/template-script.ps1` — PowerShell script boilerplate
- Added `docs/templates/template-script.sh` — Bash script boilerplate
- Added `docs/templates/template-bulk-users.csv` — Onboarding CSV format
- Added `docs/templates/template-offboarding.csv` — Offboarding CSV format
- Added README files for all domain folders
