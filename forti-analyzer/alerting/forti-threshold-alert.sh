#!/usr/bin/env bash
# ==============================================================================
# forti-threshold-alert.sh
#
# Monitors FortiAnalyzer for event spikes within a rolling time window.
# Sends a Teams or email alert when counts exceed configured thresholds.
#
# Thresholds monitored:
#   - Failed authentications > N in window
#   - IPS critical events > N in window
#   - Firewall policy violations > N in window
#   - DNS anomalies (C2 IOC hits) > N in window
#
# Usage:
#   ./forti-threshold-alert.sh [--window <minutes>] [--dry-run] [--help]
#
# Environment variables:
#   FORTI_HOST              FortiAnalyzer hostname or IP
#   FORTI_USER              API service account username
#   FORTI_PASS              API service account password
#   FORTI_ADOM              ADOM name (default: root)
#   TEAMS_WEBHOOK_URL       Teams incoming webhook for alerts
#   THRESHOLD_AUTH_FAIL     Failed auth threshold (default: 50)
#   THRESHOLD_IPS_CRITICAL  IPS critical threshold (default: 10)
#   THRESHOLD_FW_BLOCK      Firewall block threshold (default: 100)
#   THRESHOLD_DNS_ANOMALY   DNS anomaly threshold (default: 5)
#
# Author:      IT Security Team
# Version:     1.0.0
# ==============================================================================

set -euo pipefail

readonly SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_VERSION="1.0.0"
readonly LOG_DIR="/var/log/it-automation"
readonly LOG_FILE="${LOG_DIR}/forti-alert_$(date -u +%Y%m%d_%H%M%S).log"

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; NC='\033[0m'
log()     { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [INFO]    $*" | tee -a "$LOG_FILE"; }
log_warn(){ local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${YELLOW}WARN${NC}]    $*" | tee -a "$LOG_FILE"; }
log_err() { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${RED}ERROR${NC}]   $*" | tee -a "$LOG_FILE" >&2; }
log_ok()  { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${GREEN}SUCCESS${NC}] $*" | tee -a "$LOG_FILE"; }

# ── Defaults ───────────────────────────────────────────────────────────────────
WINDOW_MINUTES=15
DRY_RUN=false
FORTI_ADOM="${FORTI_ADOM:-root}"
TEAMS_WEBHOOK_URL="${TEAMS_WEBHOOK_URL:-}"

# Thresholds
T_AUTH_FAIL="${THRESHOLD_AUTH_FAIL:-50}"
T_IPS="${THRESHOLD_IPS_CRITICAL:-10}"
T_FW="${THRESHOLD_FW_BLOCK:-100}"
T_DNS="${THRESHOLD_DNS_ANOMALY:-5}"

SESSION=""
ALERTS_FIRED=0

# ── Args ───────────────────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --window) WINDOW_MINUTES="$2"; shift 2 ;;
        --dry-run) DRY_RUN=true; shift ;;
        --help|-h) grep '^#' "$0" | grep -v '#!/' | sed 's/^# \?//'; exit 0 ;;
        *) log_err "Unknown: $1"; exit 1 ;;
    esac
done

# ── Prereqs ────────────────────────────────────────────────────────────────────
check_prerequisites() {
    for var in FORTI_HOST FORTI_USER FORTI_PASS; do
        [[ -z "${!var:-}" ]] && { log_err "\$${var} not set."; exit 1; }
    done
    for cmd in curl jq; do
        command -v "$cmd" &>/dev/null || { log_err "Required: $cmd"; exit 1; }
    done
}

# ── FortiAnalyzer auth ─────────────────────────────────────────────────────────
forti_login() {
    local r
    r=$(curl -sk -X POST "https://${FORTI_HOST}/jsonrpc" \
        -H "Content-Type: application/json" \
        -d "{\"id\":1,\"method\":\"exec\",\"params\":[{\"url\":\"/sys/login/user\",\"data\":{\"user\":\"${FORTI_USER}\",\"passwd\":\"${FORTI_PASS}\"}}]}")
    local code; code=$(echo "$r" | jq -r '.result[0].status.code')
    [[ "$code" != "0" ]] && { log_err "Login failed: $r"; exit 1; }
    SESSION=$(echo "$r" | jq -r '.session')
    log_ok "Authenticated to FortiAnalyzer."
}

forti_logout() {
    [[ -z "$SESSION" ]] && return
    curl -sk -X POST "https://${FORTI_HOST}/jsonrpc" \
        -H "Content-Type: application/json" \
        -d "{\"id\":99,\"method\":\"exec\",\"params\":[{\"url\":\"/sys/logout\"}],\"session\":\"${SESSION}\"}" > /dev/null 2>&1 || true
}

# ── Query event count ──────────────────────────────────────────────────────────
query_count() {
    local filter="$1"
    local time_start
    time_start=$(date -u -d "${WINDOW_MINUTES} minutes ago" +"%Y-%m-%d %H:%M:%S" 2>/dev/null \
        || date -u -v "-${WINDOW_MINUTES}M" +"%Y-%m-%d %H:%M:%S")
    local time_end; time_end=$(date -u +"%Y-%m-%d %H:%M:%S")

    if [[ "$DRY_RUN" == true ]]; then
        echo "0"
        return
    fi

    local r
    r=$(curl -sk -X POST "https://${FORTI_HOST}/jsonrpc" \
        -H "Content-Type: application/json" \
        -d "{
            \"id\": 10,
            \"method\": \"get\",
            \"params\": [{
                \"apiver\": 3,
                \"url\": \"/logview/logsearch\",
                \"filter\": \"${filter}\",
                \"time-start\": \"${time_start}\",
                \"time-end\": \"${time_end}\",
                \"adom\": \"${FORTI_ADOM}\",
                \"logdb\": 0,
                \"device\": [{\"devid\": \"All_FortiGate\"}],
                \"limit\": 1,
                \"count\": 1
            }],
            \"session\": \"${SESSION}\"
        }")

    echo "$r" | jq -r '.result[0].total // 0' 2>/dev/null || echo "0"
}

# ── Send Teams alert ───────────────────────────────────────────────────────────
send_teams_alert() {
    local title="$1"
    local detail="$2"
    local count="$3"
    local threshold="$4"
    local colour="FF0000"

    [[ -z "$TEAMS_WEBHOOK_URL" ]] && { log_warn "TEAMS_WEBHOOK_URL not set — alert not sent."; return; }
    [[ "$DRY_RUN" == true ]] && { log "[DRY-RUN] Would send Teams alert: $title ($count > $threshold)"; return; }

    local card
    card=$(cat <<EOF
{
    "@type": "MessageCard",
    "@context": "https://schema.org/extensions",
    "themeColor": "${colour}",
    "summary": "${title}",
    "title": "🔴 FortiAnalyzer Alert: ${title}",
    "text": "**${detail}**\n\nCount in last **${WINDOW_MINUTES} minutes**: **${count}** (threshold: ${threshold})",
    "potentialAction": [{
        "@type": "OpenUri",
        "name": "Open FortiAnalyzer",
        "targets": [{"os": "default", "uri": "https://${FORTI_HOST}"}]
    }]
}
EOF
)
    curl -sf -X POST "$TEAMS_WEBHOOK_URL" \
        -H "Content-Type: application/json" \
        -d "$card" > /dev/null && log_ok "Teams alert sent: $title" || log_warn "Teams alert failed: $title"

    ALERTS_FIRED=$((ALERTS_FIRED + 1))
}

# ── Check thresholds ───────────────────────────────────────────────────────────
check_thresholds() {
    log "Checking thresholds over last ${WINDOW_MINUTES} minutes..."

    # 1. Failed authentication events
    log "  Checking failed authentications..."
    local auth_count
    auth_count=$(query_count "logtype=event and action=login and status=failed")
    log "  Auth failures: ${auth_count} (threshold: ${T_AUTH_FAIL})"
    if [[ "$auth_count" -gt "$T_AUTH_FAIL" ]]; then
        log_warn "THRESHOLD EXCEEDED: Auth failures"
        send_teams_alert \
            "Failed Authentication Spike" \
            "Unusually high number of failed login attempts detected. Possible brute-force or credential stuffing attack." \
            "$auth_count" "$T_AUTH_FAIL"
    fi

    # 2. IPS critical events
    log "  Checking IPS critical events..."
    local ips_count
    ips_count=$(query_count "logtype=ips and level<=2")
    log "  IPS critical: ${ips_count} (threshold: ${T_IPS})"
    if [[ "$ips_count" -gt "$T_IPS" ]]; then
        log_warn "THRESHOLD EXCEEDED: IPS critical events"
        send_teams_alert \
            "IPS Critical Events Spike" \
            "High number of critical IPS events detected. Review for active exploitation attempts." \
            "$ips_count" "$T_IPS"
    fi

    # 3. Firewall policy blocks
    log "  Checking firewall policy blocks..."
    local fw_count
    fw_count=$(query_count "logtype=traffic and action=deny")
    log "  FW blocks: ${fw_count} (threshold: ${T_FW})"
    if [[ "$fw_count" -gt "$T_FW" ]]; then
        log_warn "THRESHOLD EXCEEDED: Firewall blocks"
        send_teams_alert \
            "Firewall Block Spike" \
            "Elevated firewall deny events. Could indicate scanning, DDoS, or policy misconfiguration." \
            "$fw_count" "$T_FW"
    fi

    # 4. DNS anomalies
    log "  Checking DNS anomaly events..."
    local dns_count
    dns_count=$(query_count "logtype=dns and cat=botnet")
    log "  DNS anomalies: ${dns_count} (threshold: ${T_DNS})"
    if [[ "$dns_count" -gt "$T_DNS" ]]; then
        log_warn "THRESHOLD EXCEEDED: DNS anomalies (C2/botnet)"
        send_teams_alert \
            "DNS C2/Botnet Hits Detected" \
            "FortiAnalyzer detected DNS queries matching C2/botnet IOCs. Investigate affected endpoints immediately." \
            "$dns_count" "$T_DNS"
    fi
}

# ── Cleanup ────────────────────────────────────────────────────────────────────
cleanup() { forti_logout; }
trap cleanup EXIT

# ── Entry Point ────────────────────────────────────────────────────────────────
mkdir -p "$LOG_DIR"
log "============================================"
log "  FortiAnalyzer Threshold Monitor v${SCRIPT_VERSION}"
log "  Window: ${WINDOW_MINUTES} min | ADOM: ${FORTI_ADOM}"
[[ "$DRY_RUN" == true ]] && log_warn "  MODE: DRY-RUN"
log "============================================"

check_prerequisites
[[ "$DRY_RUN" == false ]] && forti_login
check_thresholds

log "============================================"
if [[ "$ALERTS_FIRED" -gt 0 ]]; then
    log_warn "  ${ALERTS_FIRED} threshold(s) exceeded. Alerts sent."
else
    log_ok "  All thresholds within normal range."
fi
log "  Log: ${LOG_FILE}"
log "============================================"
