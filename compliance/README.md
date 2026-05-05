# compliance/

Automated audit logging, compliance reporting, and data exports across the entire environment.

## Subfolders

| Folder | Purpose |
|---|---|
| `audit-logs/` | Scripts that pull and archive M365 Unified Audit Log, Entra ID sign-in logs, MDE audit |
| `dashboards/` | HTML/CSV compliance summary reports (device compliance %, MFA %, patch %) |
| `exports/` | Scheduled data exports: user lists, license counts, device inventory |

## Key Reports (planned)

| Report | Frequency | Destination |
|---|---|---|
| Device compliance summary | Daily | Email + SharePoint |
| MFA registration gaps | Weekly | Email to IT team |
| License utilisation | Monthly | Excel export to SharePoint |
| Failed sign-in spike | Real-time | Teams webhook alert |
| Inactive user accounts (30/60/90d) | Weekly | Email to IT team |
| Patch compliance by OS | Weekly | Email + SharePoint |

## Audit Log Retention

M365 Unified Audit Log retention depends on your licensing:
- **Microsoft 365 E3**: 90 days
- **Microsoft 365 E5**: 1 year
- **Microsoft 365 E5 Compliance add-on**: up to 10 years

Scripts in `audit-logs/` archive logs to a designated SharePoint document library to extend retention beyond the portal limit.
