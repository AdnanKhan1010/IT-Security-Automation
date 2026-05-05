#!/usr/bin/env bash
# ==============================================================================
# forti-log-parser.sh
#
# Pulls logs from FortiAnalyzer via JSON-RPC API, filters by severity and
# event type, and outputs structured JSON for alerting or dashboards.
# Supports threat, traffic, and UTM log types.
#
# Usage:
#   ./forti-log-parser.sh [--logtype <traffic|threat|utm>] [--hours <N>] [--dry-run] [--help]
#
# Options:
#   --logtype   Log type to pull: traffic, threat, utm (default: threat)
#   --hours     Lookback window in hours (default: 1)
#   --severity  Minimum severity: emergency,alert,critical,error,warning (default: error)
#   --dry-run   Print what would be queried without calling the API
#   --help      Show this message
#
# Environment variables:
#   FORTI_HOST    FortiAnalyzer hostname or IP
#   FORTI_USER    API service account username
#   FORTI_PASS    API service account password
#   FORTI_ADOM    ADOM name (default: root)
#
# Output:
#   JSON to stdout (pipe to jq, save to file, or POST to webhook)
#   Log to /var/log/it-automation/
#
# Author:      IT Security Team
# Version:     1.0.0
# macOS/Linux: Requires curl, jq, python3
# ==============================================================================

set -euo pipefail

# ── Constants ──────────────────────────────────────────────────────────────────
readonly SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_VERSION="1.0.0"
readonly LOG_DIR="/var/log/it-automation"
readonly LOG_FILE="${LOG_DIR}/forti-parser_$(date -u +%Y%m%d_%H%M%S).log"

# ── Colours ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; NC='\033[0m'
log()     { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [INFO]    $*" | tee -a "$LOG_FILE"; }
log_warn(){ local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${YELLOW}WARN${NC}]    $*" | tee -a "$LOG_FILE"; }
log_err() { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${RED}ERROR${NC}]   $*" | tee -a "$LOG_FILE" >&2; }
log_ok()  { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${GREEN}SUCCESS${NC}] $*" | tee -a "$LOG_FILE"; }

# ── Defaults ───────────────────────────────────────────────────────────────────
LOG_TYPE="threat"
LOOKBACK_HOURS=1
MIN_SEVERITY="error"
DRY_RUN=false
FORTI_ADOM="${FORTI_ADOM:-root}"

# ── Argument parsing ───────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --logtype)  LOG_TYPE="$2";      shift 2 ;;
        --hours)    LOOKBACK_HOURS="$2"; shift 2 ;;
        --severity) MIN_SEVERITY="$2";  shift 2 ;;
        --dry-run)  DRY_RUN=true;       shift ;;
        --help|-h)  grep '^#' "$0" | grep -v '#!/' | sed 's/^# \?//'; exit 0 ;;
        *) log_err "Unknown argument: $1"; exit 1 ;;
    esac
done

# ── Severity map to numeric level (FortiAnalyzer uses 0-6) ────────────────────
severity_to_level() {
    case "$1" in
        emergency) echo 0 ;;
        alert)     echo 1 ;;
        critical)  echo 2 ;;
        error)     echo 3 ;;
        warning)   echo 4 ;;
        notice)    echo 5 ;;
        info)      echo 6 ;;
        *)         echo 3 ;;
    esac
}

# ── Prerequisites ──────────────────────────────────────────────────────────────
check_prerequisites() {
    for var in FORTI_HOST FORTI_USER FORTI_PASS; do
        [[ -z "${!var:-}" ]] && { log_err "\$${var} is not set."; exit 1; }
    done
    for cmd in curl jq python3; do
        command -v "$cmd" &>/dev/null || { log_err "Required: $cmd"; exit 1; }
    done
}

# ── Authenticate to FortiAnalyzer ──────────────────────────────────────────────
forti_login() {
    log "Logging in to FortiAnalyzer: ${FORTI_HOST}"
    local response
    response=$(curl -sk -X POST "https://${FORTI_HOST}/jsonrpc" \
        -H "Content-Type: application/json" \
        -d "{
            \"id\": 1,
            \"method\": \"exec\",
            \"params\": [{
                \"url\": \"/sys/login/user\",
                \"data\": {\"user\": \"${FORTI_USER}\", \"passwd\": \"${FORTI_PASS}\"}
            }]
        }")

    local status
    status=$(echo "$response" | jq -r '.result[0].status.code' 2>/dev/null || echo "-1")
    if [[ "$status" != "0" ]]; then
        log_err "Login failed. Status: $status. Response: $response"
        exit 1
    fi

    SESSION=$(echo "$response" | jq -r '.session')
    log_ok "Authenticated. Session acquired."
}

# ── Logout ─────────────────────────────────────────────────────────────────────
forti_logout() {
    [[ -z "${SESSION:-}" ]] && return
    curl -sk -X POST "https://${FORTI_HOST}/jsonrpc" \
        -H "Content-Type: application/json" \
        -d "{\"id\": 99, \"method\": \"exec\", \"params\": [{\"url\": \"/sys/logout\"}], \"session\": \"${SESSION}\"}" > /dev/null 2>&1 || true
    log "Logged out of FortiAnalyzer."
}

# ── Pull logs ──────────────────────────────────────────────────────────────────
pull_logs() {
    local sev_level
    sev_level=$(severity_to_level "$MIN_SEVERITY")

    # Calculate time range
    local time_start time_end
    time_end=$(date -u +"%Y-%m-%d %H:%M:%S")
    time_start=$(date -u -d "${LOOKBACK_HOURS} hours ago" +"%Y-%m-%d %H:%M:%S" 2>/dev/null \
        || date -u -v "-${LOOKBACK_HOURS}H" +"%Y-%m-%d %H:%M:%S")  # macOS fallback

    log "Pulling ${LOG_TYPE} logs | From: ${time_start} | Severity <= level ${sev_level}"

    if [[ "$DRY_RUN" == true ]]; then
        log "[DRY-RUN] Would query FortiAnalyzer for ${LOG_TYPE} logs from ${time_start} to ${time_end}"
        echo '{"dry_run": true, "would_query": {"logtype": "'"${LOG_TYPE}"'", "from": "'"${time_start}"'", "to": "'"${time_end}"'"}}'
        return
    fi

    local response
    response=$(curl -sk -X POST "https://${FORTI_HOST}/jsonrpc" \
        -H "Content-Type: application/json" \
        -d "{
            \"id\": 2,
            \"method\": \"get\",
            \"params\": [{
                \"apiver\": 3,
                \"url\": \"/logview/logsearch\",
                \"filter\": \"logtype=${LOG_TYPE} and level<=${sev_level}\",
                \"time-start\": \"${time_start}\",
                \"time-end\": \"${time_end}\",
                \"adom\": \"${FORTI_ADOM}\",
                \"logdb\": 0,
                \"device\": [{\"devid\": \"All_FortiGate\"}],
                \"limit\": 1000,
                \"offset\": 0
            }],
            \"session\": \"${SESSION}\"
        }")

    local code
    code=$(echo "$response" | jq -r '.result[0].status.code' 2>/dev/null || echo "-1")
    if [[ "$code" != "0" ]]; then
        log_err "Log query failed. Code: $code"
        echo "$response" | jq . >&2
        exit 1
    fi

    local count
    count=$(echo "$response" | jq '.result[0].data | length' 2>/dev/null || echo "0")
    log_ok "Retrieved ${count} log entries."

    # Output structured JSON with metadata wrapper
    echo "$response" | jq '{
        metadata: {
            query_time: now | todate,
            logtype: "'"${LOG_TYPE}"'",
            adom: "'"${FORTI_ADOM}"'",
            min_severity: "'"${MIN_SEVERITY}"'",
            lookback_hours: '"${LOOKBACK_HOURS}"',
            count: (.result[0].data | length)
        },
        logs: .result[0].data
    }'
}

# ── Cleanup trap ───────────────────────────────────────────────────────────────
cleanup() {
    local code=$?
    forti_logout
    [[ $code -ne 0 ]] && log_err "Exited with code ${code}."
}
trap cleanup EXIT

# ── Entry Point ────────────────────────────────────────────────────────────────
mkdir -p "$LOG_DIR"
log "============================================"
log "  FortiAnalyzer Log Parser v${SCRIPT_VERSION}"
log "  LogType: ${LOG_TYPE} | Hours: ${LOOKBACK_HOURS} | Min Severity: ${MIN_SEVERITY}"
log "============================================"

check_prerequisites

if [[ "$DRY_RUN" == false ]]; then
    forti_login
fi

pull_logs

log_ok "Parser complete."
