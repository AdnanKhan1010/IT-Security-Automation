#!/usr/bin/env bash
# ==============================================================================
# template-script.sh
# Short one-line description of what this script does.
#
# Description:
#   Longer description. Include:
#   - What it automates
#   - What APIs / commands it calls
#   - Any side effects
#
# Usage:
#   sudo ./template-script.sh [--dry-run] [--help]
#
# Options:
#   --dry-run    Log what would happen without making changes
#   --help       Show this help message
#
# Environment variables required:
#   AZURE_TENANT_ID      Entra ID tenant ID
#   AZURE_CLIENT_ID      App registration client ID
#   AZURE_CLIENT_SECRET  App registration client secret
#
# Author:       Your Name
# Version:      1.0.0
# Last Updated: YYYY-MM-DD
# macOS:        13+ (Ventura)
# ==============================================================================

set -euo pipefail

# ── Constants ──────────────────────────────────────────────────────────────────
readonly SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_VERSION="1.0.0"
readonly LOG_DIR="/var/log/it-automation"
readonly LOG_FILE="${LOG_DIR}/${SCRIPT_NAME%.sh}_$(date -u +%Y%m%d_%H%M%S).log"
readonly DRY_RUN_FLAG="${DRY_RUN:-false}"

# ── Colours ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; NC='\033[0m'

# ── Logging ────────────────────────────────────────────────────────────────────
log()     { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [INFO]    $*" | tee -a "$LOG_FILE"; }
log_warn(){ local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${YELLOW}WARN${NC}]    $*" | tee -a "$LOG_FILE"; }
log_err() { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${RED}ERROR${NC}]   $*" | tee -a "$LOG_FILE" >&2; }
log_ok()  { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${GREEN}SUCCESS${NC}] $*" | tee -a "$LOG_FILE"; }

# ── Usage ──────────────────────────────────────────────────────────────────────
usage() {
    grep '^#' "$0" | grep -v '#!/' | sed 's/^# \?//'
    exit 0
}

# ── Argument parsing ───────────────────────────────────────────────────────────
DRY_RUN=false

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=true ;;
        --help|-h) usage ;;
        *) log_err "Unknown argument: $arg"; exit 1 ;;
    esac
done

# ── Prerequisites check ────────────────────────────────────────────────────────
check_prerequisites() {
    log "Checking prerequisites..."

    # Required environment variables
    for var in AZURE_TENANT_ID AZURE_CLIENT_ID AZURE_CLIENT_SECRET; do
        if [[ -z "${!var:-}" ]]; then
            log_err "Required environment variable \$${var} is not set."
            exit 1
        fi
    done

    # Required tools
    for cmd in curl jq; do
        if ! command -v "$cmd" &>/dev/null; then
            log_err "Required command not found: $cmd"
            exit 1
        fi
    done

    log_ok "Prerequisites satisfied."
}

# ── Setup log directory ────────────────────────────────────────────────────────
setup_logging() {
    if [[ ! -d "$LOG_DIR" ]]; then
        mkdir -p "$LOG_DIR"
        chmod 750 "$LOG_DIR"
    fi
}

# ── Dry-run wrapper ────────────────────────────────────────────────────────────
# Usage: run_or_dryrun "description" command [args...]
run_or_dryrun() {
    local description="$1"; shift
    if [[ "$DRY_RUN" == true ]]; then
        log "[DRY-RUN] Would: ${description}"
    else
        log "Executing: ${description}"
        "$@"
    fi
}

# ── Main Logic ─────────────────────────────────────────────────────────────────
main() {
    log "Starting ${SCRIPT_NAME} v${SCRIPT_VERSION}"
    [[ "$DRY_RUN" == true ]] && log_warn "DRY-RUN mode — no changes will be made."

    # TODO: Replace with your actual logic
    run_or_dryrun "example action on target" echo "doing the thing"

    log_ok "Script completed successfully."
}

# ── Cleanup on exit ────────────────────────────────────────────────────────────
cleanup() {
    local exit_code=$?
    if [[ $exit_code -ne 0 ]]; then
        log_err "Script exited with code ${exit_code}. See log: ${LOG_FILE}"
    else
        log "Log written to: ${LOG_FILE}"
    fi
}
trap cleanup EXIT

# ── Entry Point ────────────────────────────────────────────────────────────────
setup_logging
check_prerequisites
main
