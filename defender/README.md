# defender/

PowerShell automation for **Microsoft Defender for Endpoint (MDE)** using the Defender API and Microsoft Graph Security API.

## Subfolders

| Folder | Purpose |
|---|---|
| `alerts/` | Retrieve, triage, and update MDE alerts; auto-assign by severity |
| `policies/` | Deploy and audit attack surface reduction (ASR), AV, and firewall policies |
| `hunting/` | KQL advanced hunting queries for threat detection |
| `remediation/` | Isolate machines, run AV scans, collect investigation packages |

## Required Permissions (App Registration)

| Permission | Type |
|---|---|
| `Alert.ReadWrite.All` | Application |
| `Machine.ReadWrite.All` | Application |
| `SecurityEvents.ReadWrite.All` | Application |
| `ThreatHunting.Read.All` | Application |

## MDE API Base URL

```powershell
$MdeBaseUrl = "https://api.securitycenter.microsoft.com/api"
```

## Notes

- Remediation actions (isolate, scan) are **irreversible in the short term** — always test with `-WhatIf` first
- Hunting queries live as `.kql` files alongside wrapper `.ps1` scripts
- Alerts older than 180 days are auto-archived by MDE; scripts handle pagination accordingly
