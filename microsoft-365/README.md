# microsoft-365/

PowerShell automation for Microsoft 365 administration via the **Microsoft Graph API** and **Exchange Online Management** module.

## Subfolders

| Folder | Purpose |
|---|---|
| `users/` | Create, update, disable, delete M365 users; manage properties and photo |
| `groups/` | Security group and M365 group management; dynamic group rules |
| `licensing/` | Assign, remove, audit, and rebalance licenses across the tenant |
| `exchange/` | Mailbox creation, shared mailboxes, mail flow rules, retention |
| `sharepoint/` | Site provisioning, permissions, storage quota management |

## Required Permissions (App Registration)

| Permission | Type | Used by |
|---|---|---|
| `User.ReadWrite.All` | Application | users/ |
| `Group.ReadWrite.All` | Application | groups/ |
| `Directory.ReadWrite.All` | Application | users/, groups/ |
| `Organization.Read.All` | Application | licensing/ |
| `Sites.FullControl.All` | Application | sharepoint/ |

Exchange scripts use **delegated** auth via `Connect-ExchangeOnline`.

## Authentication Pattern

```powershell
# Used by all scripts in this folder
Import-Module Microsoft.Graph.Authentication

Connect-MgGraph -TenantId $env:AZURE_TENANT_ID `
                -ClientId $env:AZURE_CLIENT_ID `
                -ClientSecretCredential (
                  [System.Net.NetworkCredential]::new("", $env:AZURE_CLIENT_SECRET).SecurePassword
                )
```
