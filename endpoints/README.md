# endpoints/

Device automation for the hybrid Windows + macOS fleet. All devices are Entra ID (Azure AD) joined and managed via **Microsoft Intune**.

## Structure

```
endpoints/
├── windows/          # PowerShell 7+ (.ps1)
│   ├── onboarding/   # New device setup, domain join verification, baseline config
│   ├── patching/     # Windows Update automation, patch status reporting
│   ├── compliance/   # CIS benchmark checks, Intune compliance state
│   └── monitoring/   # Event log collection, health checks, disk/perf alerts
├── macos/            # Bash (.sh)
│   ├── onboarding/   # macOS setup, MDM profile verification, baseline config
│   ├── patching/     # softwareupdate automation, Homebrew patching
│   ├── compliance/   # CIS macOS benchmark checks, MDM compliance state
│   └── monitoring/   # Unified log collection, health checks
└── shared/           # Shared config, constants, and helper logic
```

## Platform Conventions

### Windows (PowerShell)
- PowerShell 7.2+ required (`pwsh.exe`)
- Run as: SYSTEM (via Intune proactive remediation) or local admin
- Output: structured JSON to stdout + `./logs/` directory

### macOS (Bash)
- macOS 13 (Ventura) minimum
- Run as: root via MDM (Jamf / Intune)
- Output: syslog-compatible lines to `/var/log/it-automation/`

## Intune Deployment

Scripts in `windows/` can be deployed as:
- **Intune Platform Scripts** — one-time or recurring execution as SYSTEM
- **Proactive Remediations** — detection + remediation script pairs

Scripts in `macos/` can be deployed as:
- **Intune Shell Scripts** — run as root via MDM agent
