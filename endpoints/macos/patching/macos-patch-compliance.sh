#!/usr/bin/env bash
# ==============================================================================
# macos-patch-compliance.sh
#
# Checks macOS software update compliance and installs available patches.
# Supports both detection (exit codes for Intune) and remediation modes.
# Also patches Homebrew packages if Homebrew is installed.
#
# Usage:
#   sudo ./macos-patch-compliance.sh [--mode detect|remediate] [--dry-run] [--help]
#
# Options:
#   --mode detect      Check for updates, exit 1 if non-compliant (Intune detection)
#   --mode remediate   Download and install all available updates
#   --max-age <N>      Flag as non-compliant if last patch > N days ago (default: 30)
#   --dry-run          Show what would be done without installing
#   --help             Show this message
#
# Exit codes (detect mode):
#   0 = Compliant (no missing updates)
#   1 = Non-compliant (updates available) — triggers Intune remediation
#
# Deployed via:
#   Intune > Devices > macOS > Shell scripts (run as root)
#   Or Intune Proactive Remediations (detect + remediate pair)
#
# Author:      IT Security Team
# Version:     1.0.0
# macOS:       13+ (Ventura)
# ==============================================================================

set -euo pipefail

readonly SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_VERSION="1.0.0"
readonly LOG_DIR="/var/log/it-automation"
readonly LOG_FILE="${LOG_DIR}/patch_$(date -u +%Y%m%d_%H%M%S).log"
readonly LAST_PATCH_FILE="/var/it-automation/last-patch-date"

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; NC='\033[0m'
log()     { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [INFO]    $*" | tee -a "$LOG_FILE"; }
log_warn(){ local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${YELLOW}WARN${NC}]    $*" | tee -a "$LOG_FILE"; }
log_err() { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${RED}ERROR${NC}]   $*" | tee -a "$LOG_FILE" >&2; }
log_ok()  { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${GREEN}SUCCESS${NC}] $*" | tee -a "$LOG_FILE"; }

# ── Defaults ───────────────────────────────────────────────────────────────────
MODE="detect"
MAX_AGE_DAYS=30
DRY_RUN=false

# ── Args ───────────────────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)     MODE="$2";         shift 2 ;;
        --max-age)  MAX_AGE_DAYS="$2"; shift 2 ;;
        --dry-run)  DRY_RUN=true;      shift ;;
        --help|-h)  grep '^#' "$0" | grep -v '#!/' | sed 's/^# \?//'; exit 0 ;;
        *) log_err "Unknown: $1"; exit 1 ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || { log_err "Must run as root."; exit 1; }

# ── Check last patch date ──────────────────────────────────────────────────────
check_last_patch_age() {
    if [[ -f "$LAST_PATCH_FILE" ]]; then
        local last_patch_ts
        last_patch_ts=$(cat "$LAST_PATCH_FILE")
        local now_ts; now_ts=$(date +%s)
        local age_days=$(( (now_ts - last_patch_ts) / 86400 ))
        log "Last patch: ${age_days} day(s) ago."
        if [[ $age_days -gt $MAX_AGE_DAYS ]]; then
            log_warn "Last patch is ${age_days} days old (max: ${MAX_AGE_DAYS})."
            return 1
        fi
        return 0
    else
        log_warn "No patch history found — treating as non-compliant."
        return 1
    fi
}

# ── Get available OS updates ───────────────────────────────────────────────────
get_available_updates() {
    log "Checking for macOS software updates..."
    local updates
    updates=$(softwareupdate --list 2>&1 | grep -E "^\s*\*|^\s*-" | grep -v "No new software" || true)
    echo "$updates"
}

# ── Count available updates ────────────────────────────────────────────────────
count_updates() {
    local update_list="$1"
    if [[ -z "$update_list" ]]; then echo "0"; return; fi
    echo "$update_list" | grep -c "^\s*\*" || echo "0"
}

# ── Detection mode ─────────────────────────────────────────────────────────────
run_detection() {
    log "════ Mode: DETECTION ════"

    local non_compliant=false

    # Check patch age
    check_last_patch_age || non_compliant=true

    # Check available updates
    local updates
    updates=$(get_available_updates)
    local update_count
    update_count=$(count_updates "$updates")
    log "Available updates: ${update_count}"

    if [[ "$update_count" -gt 0 ]]; then
        log_warn "Available updates:"
        echo "$updates" | while read -r line; do log "  $line"; done
        non_compliant=true
    fi

    if [[ "$non_compliant" == true ]]; then
        log_warn "RESULT: NON-COMPLIANT — ${update_count} update(s) available."
        exit 1  # Intune: triggers remediation
    else
        log_ok "RESULT: COMPLIANT — system is up to date."
        exit 0
    fi
}

# ── Remediation mode ───────────────────────────────────────────────────────────
run_remediation() {
    log "════ Mode: REMEDIATION ════"

    local updates
    updates=$(get_available_updates)
    local update_count
    update_count=$(count_updates "$updates")

    if [[ "$update_count" -eq 0 ]]; then
        log_ok "No updates available — system is already up to date."
        return 0
    fi

    log "Installing ${update_count} available update(s)..."

    if [[ "$DRY_RUN" == true ]]; then
        log "[DRY-RUN] Would run: softwareupdate --install --all --restart"
        log "Available updates:"
        echo "$updates" | while read -r line; do log "  $line"; done
        return 0
    fi

    # Install all recommended updates
    log "Starting softwareupdate installation..."
    softwareupdate --install --all --no-scan 2>&1 | tee -a "$LOG_FILE" || {
        log_err "softwareupdate failed. Check log: $LOG_FILE"
        exit 1
    }

    # Record last patch timestamp
    mkdir -p /var/it-automation
    date +%s > "$LAST_PATCH_FILE"
    log_ok "OS updates installed. Timestamp recorded."

    # Homebrew updates (if present)
    patch_homebrew

    # Check if restart is required
    if softwareupdate --list 2>&1 | grep -qi "restart"; then
        log_warn "A restart is required to complete installation."
        log_warn "Intune MDM will schedule a restart as per policy."
    else
        log_ok "No restart required."
    fi
}

# ── Homebrew patching ──────────────────────────────────────────────────────────
patch_homebrew() {
    local brew_path
    brew_path=$(command -v brew 2>/dev/null || echo "")

    if [[ -z "$brew_path" ]]; then
        log "Homebrew not installed — skipping."
        return
    fi

    log "Updating Homebrew packages..."
    if [[ "$DRY_RUN" == true ]]; then
        log "[DRY-RUN] Would run: brew update && brew upgrade"
        return
    fi

    # Run as the actual user, not root (Homebrew doesn't like running as root)
    local current_user
    current_user=$(stat -f "%Su" /dev/console 2>/dev/null || echo "")

    if [[ -n "$current_user" && "$current_user" != "root" ]]; then
        log "Running Homebrew update as user: ${current_user}"
        sudo -u "$current_user" "$brew_path" update 2>&1 | tee -a "$LOG_FILE" || log_warn "brew update failed."
        sudo -u "$current_user" "$brew_path" upgrade 2>&1 | tee -a "$LOG_FILE" || log_warn "brew upgrade failed."
        sudo -u "$current_user" "$brew_path" cleanup 2>&1 | tee -a "$LOG_FILE" || true
        log_ok "Homebrew packages updated."
    else
        log_warn "Could not determine logged-in user for Homebrew — skipping."
    fi
}

# ── Cleanup ────────────────────────────────────────────────────────────────────
cleanup() {
    local code=$?
    [[ $code -ne 0 && "$MODE" == "remediate" ]] && log_err "Exited with code ${code}."
    log "Log: ${LOG_FILE}"
}
trap cleanup EXIT

# ── Entry Point ────────────────────────────────────────────────────────────────
mkdir -p "$LOG_DIR" /var/it-automation
log "============================================"
log "  macOS Patch Compliance v${SCRIPT_VERSION}"
log "  Host: $(hostname) | macOS: $(sw_vers -productVersion)"
log "  Mode: ${MODE} | Max age: ${MAX_AGE_DAYS}d"
[[ "$DRY_RUN" == true ]] && log_warn "  DRY-RUN"
log "============================================"

case "$MODE" in
    detect)    run_detection ;;
    remediate) run_remediation ;;
    *) log_err "Unknown mode: $MODE"; exit 1 ;;
esac
