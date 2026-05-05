# forti-analyzer/

Bash and PowerShell scripts for **FortiAnalyzer** log management, automated reporting, and threshold-based alerting via the FortiAnalyzer JSON-RPC API.

## Subfolders

| Folder | Purpose |
|---|---|
| `log-parsing/` | Pull, filter, and transform FortiAnalyzer log data |
| `reports/` | Generate and export scheduled PDF/CSV reports |
| `alerting/` | Threshold alerting — email or Teams webhook on event spikes |

## Authentication

FortiAnalyzer uses session-based auth via JSON-RPC:

```bash
# Login and capture session token
SESSION=$(curl -sk -X POST "https://${FORTI_HOST}/jsonrpc" \
  -H "Content-Type: application/json" \
  -d "{\"id\":1,\"method\":\"exec\",\"params\":[{\"url\":\"/sys/login/user\",
       \"data\":{\"user\":\"${FORTI_USER}\",\"passwd\":\"${FORTI_PASS}\"}}]}" \
  | jq -r '.result[0].session')
```

Required environment variables:
```bash
export FORTI_HOST="your-fortianalyzer-hostname-or-ip"
export FORTI_USER="api-service-account"
export FORTI_PASS="your-password"
```

## Notes

- API access must be enabled on the FortiAnalyzer: `System Settings > Admin > Admin Settings > Enable JSON API Access`
- Use a **dedicated read-only API service account** — do not use admin credentials
- All log queries use ADOM context; set `FORTI_ADOM` env var to your ADOM name
