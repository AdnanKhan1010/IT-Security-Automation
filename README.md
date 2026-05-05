# IT Security Automation

Centralised automation library for cybersecurity and IT infrastructure management across a 1000+ endpoint hybrid environment. All scripts are written against **Microsoft 365**, **Microsoft Defender for Endpoint**, **FortiAnalyzer**, and a **Windows / macOS** hybrid device fleet joined to Entra ID (Azure AD).

---

## Stack

| Platform | Role |
|---|---|
| Microsoft 365 Admin Centre | User, group, license, Exchange, SharePoint management |
| Microsoft Entra ID | Identity, device registration, Conditional Access |
| Microsoft Defender for Endpoint | EDR, threat hunting, automated remediation |
| FortiAnalyzer | Log aggregation, reporting, SIEM alerting |
| Microsoft Intune | MDM policy, compliance, patching |
| Windows 10/11 | Primary endpoint OS — PowerShell 7+ |
| macOS (Ventura / Sonoma) | Secondary endpoint OS — Bash / zsh |

---

## Repository Structure

```
IT-Security-Automation/
├── microsoft-365/          # M365 Admin: users, groups, licensing, Exchange, SharePoint
├── defender/               # MDE: alerts, policies, hunting queries, remediation
├── forti-analyzer/         # Log parsing, scheduled reports, threshold alerting
├── endpoints/
│   ├── windows/            # PowerShell scripts (.ps1)
│   ├── macos/              # Bash scripts (.sh)
│   └── shared/             # Logic / config shared across platforms
├── identity/               # User lifecycle: onboarding, offboarding, MFA, Cond. Access
├── compliance/             # Audit logs, compliance dashboards, data exports
├── docs/                   # Runbooks and script templates
└── .github/workflows/      # CI: PSScriptAnalyzer + ShellCheck linting
```

---

## Script Conventions

### PowerShell (Windows)
- Minimum version: **PowerShell 7.2+**
- Required modules declared at top of each script with `#Requires -Modules`
- All scripts use `[CmdletBinding()]` and support `-WhatIf` for dry-run testing
- Secrets loaded from environment variables — **never hardcoded**
- Log output written to `./logs/` with UTC timestamps

### Bash / zsh (macOS)
- Scripts begin with `#!/usr/bin/env bash` and `set -euo pipefail`
- macOS 13 (Ventura) minimum
- Homebrew used for tooling dependencies where needed
- Log output to `/var/log/it-automation/` with timestamps

### Shared Standards
- All scripts are **idempotent** — safe to run multiple times
- CSV-driven where bulk operations are needed (see `docs/templates/`)
- Sensitive values (tenant ID, client secrets) stored as GitHub Secrets or env vars
- Every script has a `--help` / `-Help` flag with usage examples

---

## Getting Started

### Prerequisites

```powershell
# Install required PowerShell modules (run once)
Install-Module Microsoft.Graph -Scope CurrentUser -Force
Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force
Install-Module Az -Scope CurrentUser -Force
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
```

```bash
# macOS — install dependencies (run once)
brew install jq
brew install curl
```

### Authentication

Scripts use **Microsoft Graph API** with app registration (client credentials) or delegated auth (interactive). Set these environment variables before running:

```bash
export AZURE_TENANT_ID="your-tenant-id"
export AZURE_CLIENT_ID="your-app-client-id"
export AZURE_CLIENT_SECRET="your-client-secret"
```

Or for PowerShell:

```powershell
$env:AZURE_TENANT_ID   = "your-tenant-id"
$env:AZURE_CLIENT_ID   = "your-app-client-id"
$env:AZURE_CLIENT_SECRET = "your-client-secret"
```

---

## CI / CD

Every pull request runs:
- **PSScriptAnalyzer** — lints all `.ps1` files
- **ShellCheck** — lints all `.sh` files
- Both must pass before merge

See `.github/workflows/` for pipeline definitions.

---

## Contributing

1. Branch from `main` — name format: `feature/<area>-<short-description>`
2. One script per file, one purpose per script
3. Update the relevant `README.md` inside the subfolder
4. PR description must include: what it does, tested on, any required permissions

---

## Security Notes

- **Never commit credentials, tokens, or secrets**
- The `.gitignore` excludes `.env`, `*.key`, `*.pfx`, `secrets/`, and log files
- All scripts that modify users/devices support `-WhatIf` (PS) or `--dry-run` (bash) — use them first

---

## Changelog

See [CHANGELOG.md](./CHANGELOG.md)
