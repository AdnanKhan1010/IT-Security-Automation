#!/usr/bin/env bash
# ==============================================================================
# macos-onboarding-baseline.sh
#
# Runs on a new macOS device during onboarding. Verifies MDM enrolment,
# applies baseline security configuration, and reports status back via
# a Microsoft Graph API call to the IT audit log SharePoint list.
#
# Usage:
#   sudo ./macos-onboarding-baseline.sh [--dry-run] [--help]
#
# Options:
#   --dry-run    Log what would happen without making changes
#   --help       Show this help message
#
# Environment variables (set by MDM / Intune before deployment):
#   AZURE_TENANT_ID      Entra ID tenant ID
#   AZURE_CLIENT_ID      App registration client ID
#   AZURE_CLIENT_SECRET  App registration client secret
#   IT_SHAREPOINT_SITE   SharePoint site ID for audit logging (optional)
#   DEVICE_OWNER_UPN     UPN of the assigned user (optional)
#
# Deployed via:
#   Intune > Devices > macOS > Shell scripts (run as root)
#
# Author:      IT Security Team
# Version:     1.0.0
# Last Updated: 2025-01-01
# macOS:       13+ (Ventura)
# ==============================================================================

set -euo pipefail

# ── Constants ──────────────────────────────────────────────────────────────────
readonly SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_VERSION="1.0.0"
readonly LOG_DIR="/var/log/it-automation"
readonly LOG_FILE="${LOG_DIR}/onboarding_$(date -u +%Y%m%d_%H%M%S).log"
readonly BASELINE_MARKER="/var/it-automation/.baseline-complete"

# ── Colours ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'

# ── Logging ────────────────────────────────────────────────────────────────────
log()     { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [INFO]    $*" | tee -a "$LOG_FILE"; }
log_warn(){ local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${YELLOW}WARN${NC}]    $*" | tee -a "$LOG_FILE"; }
log_err() { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${RED}ERROR${NC}]   $*" | tee -a "$LOG_FILE" >&2; }
log_ok()  { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${GREEN}SUCCESS${NC}] $*" | tee -a "$LOG_FILE"; }
log_step(){ local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] [${CYAN}STEP${NC}]    $*" | tee -a "$LOG_FILE"; }

# ── Args ───────────────────────────────────────────────────────────────────────
DRY_RUN=false
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=true ;;
        --help|-h) grep '^#' "$0" | grep -v '#!/' | sed 's/^# \?//'; exit 0 ;;
        *) log_err "Unknown argument: $arg"; exit 1 ;;
    esac
done

run_or_dry() {
    local desc="$1"; shift
    if [[ "$DRY_RUN" == true ]]; then
        log "[DRY-RUN] Would: ${desc}"
    else
        "$@"
    fi
}

# ── Setup ──────────────────────────────────────────────────────────────────────
setup() {
    [[ "$(id -u)" -eq 0 ]] || { log_err "Must run as root (sudo)."; exit 1; }
    mkdir -p "$LOG_DIR" /var/it-automation
    chmod 750 "$LOG_DIR"
    log "============================================"
    log "  macOS Onboarding Baseline v${SCRIPT_VERSION}"
    log "  Host: $(hostname)"
    log "  macOS: $(sw_vers -productVersion)"
    log "  Serial: $(system_profiler SPHardwareDataType | awk '/Serial Number/{print $4}')"
    [[ "$DRY_RUN" == true ]] && log_warn "  MODE: DRY-RUN"
    log "============================================"
}

# ── 1. MDM enrolment check ─────────────────────────────────────────────────────
check_mdm_enrolment() {
    log_step "1/8 Checking MDM enrolment..."
    if profiles status -type enrollment 2>/dev/null | grep -q "MDM enrollment: Yes"; then
        log_ok "Device is MDM enrolled."
    else
        log_warn "Device is NOT MDM enrolled. Enrolment is required for compliance."
        # Do not exit — continue baseline but flag in report
        echo "MDM_ENROLLED=false" >> /var/it-automation/baseline-status.env
        return
    fi
    echo "MDM_ENROLLED=true" >> /var/it-automation/baseline-status.env
}

# ── 2. FileVault check / enable ────────────────────────────────────────────────
check_filevault() {
    log_step "2/8 Checking FileVault disk encryption..."
    local status
    status=$(fdesetup status 2>/dev/null)

    if echo "$status" | grep -q "FileVault is On"; then
        log_ok "FileVault is enabled."
        echo "FILEVAULT=enabled" >> /var/it-automation/baseline-status.env
    else
        log_warn "FileVault is OFF. MDM policy should enforce this — flagging for remediation."
        echo "FILEVAULT=disabled" >> /var/it-automation/baseline-status.env
        # FileVault must be enabled via MDM DEP profile; we flag but don't force here
    fi
}

# ── 3. System Integrity Protection check ──────────────────────────────────────
check_sip() {
    log_step "3/8 Checking System Integrity Protection (SIP)..."
    if csrutil status 2>/dev/null | grep -q "enabled"; then
        log_ok "SIP is enabled."
        echo "SIP=enabled" >> /var/it-automation/baseline-status.env
    else
        log_err "SIP is DISABLED. This is a critical security misconfiguration."
        echo "SIP=disabled" >> /var/it-automation/baseline-status.env
    fi
}

# ── 4. Gatekeeper check ────────────────────────────────────────────────────────
check_gatekeeper() {
    log_step "4/8 Checking Gatekeeper..."
    if spctl --status 2>/dev/null | grep -q "assessments enabled"; then
        log_ok "Gatekeeper is enabled."
        echo "GATEKEEPER=enabled" >> /var/it-automation/baseline-status.env
    else
        log_warn "Gatekeeper is disabled. Enabling..."
        run_or_dry "Enable Gatekeeper" spctl --master-enable
        log_ok "Gatekeeper enabled."
        echo "GATEKEEPER=enabled" >> /var/it-automation/baseline-status.env
    fi
}

# ── 5. Firewall check / enable ─────────────────────────────────────────────────
check_firewall() {
    log_step "5/8 Checking application firewall..."
    local fw_state
    fw_state=$(defaults read /Library/Preferences/com.apple.alf globalstate 2>/dev/null || echo "0")

    if [[ "$fw_state" -ge 1 ]]; then
        log_ok "Application firewall is enabled (state: ${fw_state})."
        echo "FIREWALL=enabled" >> /var/it-automation/baseline-status.env
    else
        log_warn "Firewall is OFF. Enabling..."
        run_or_dry "Enable application firewall" defaults write /Library/Preferences/com.apple.alf globalstate -int 1
        run_or_dry "Enable stealth mode" defaults write /Library/Preferences/com.apple.alf stealthenabled -int 1
        log_ok "Firewall enabled with stealth mode."
        echo "FIREWALL=enabled" >> /var/it-automation/baseline-status.env
    fi
}

# ── 6. Screen lock / auto-lock check ──────────────────────────────────────────
check_screen_lock() {
    log_step "6/8 Checking screen lock settings..."
    # Verify screensaver password is required — this is typically MDM-managed
    local pw_required
    pw_required=$(defaults read com.apple.screensaver askForPassword 2>/dev/null || echo "0")

    if [[ "$pw_required" -eq 1 ]]; then
        log_ok "Screensaver password is required."
        echo "SCREEN_LOCK=enabled" >> /var/it-automation/baseline-status.env
    else
        log_warn "Screensaver password not enforced. Enabling..."
        run_or_dry "Require password on screensaver" defaults write com.apple.screensaver askForPassword -int 1
        run_or_dry "Set password delay to immediate" defaults write com.apple.screensaver askForPasswordDelay -int 0
        echo "SCREEN_LOCK=enabled" >> /var/it-automation/baseline-status.env
    fi
}

# ── 7. Automatic updates check ─────────────────────────────────────────────────
check_auto_updates() {
    log_step "7/8 Checking automatic software updates..."
    local auto_check
    auto_check=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled 2>/dev/null || echo "0")

    if [[ "$auto_check" -eq 1 ]]; then
        log_ok "Automatic update checks are enabled."
        echo "AUTO_UPDATES=enabled" >> /var/it-automation/baseline-status.env
    else
        log_warn "Automatic updates disabled. Enabling..."
        run_or_dry "Enable automatic update checks" defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true
        run_or_dry "Enable automatic downloads" defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool true
        run_or_dry "Enable security updates" defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true
        echo "AUTO_UPDATES=enabled" >> /var/it-automation/baseline-status.env
    fi
}

# ── 8. Microsoft Defender for Endpoint check ───────────────────────────────────
check_mde() {
    log_step "8/8 Checking Microsoft Defender for Endpoint..."
    if command -v mdatp &>/dev/null; then
        local health
        health=$(mdatp health --output json 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('healthy','unknown'))" 2>/dev/null || echo "unknown")
        if [[ "$health" == "True" ]] || [[ "$health" == "true" ]]; then
            log_ok "Microsoft Defender for Endpoint is healthy."
            echo "MDE=healthy" >> /var/it-automation/baseline-status.env
        else
            log_warn "MDE is installed but reports unhealthy (health: ${health})."
            echo "MDE=unhealthy" >> /var/it-automation/baseline-status.env
        fi
    else
        log_err "Microsoft Defender for Endpoint is NOT installed."
        echo "MDE=not_installed" >> /var/it-automation/baseline-status.env
    fi
}

# ── Report to Graph API ────────────────────────────────────────────────────────
report_to_graph() {
    log_step "Reporting baseline status to Microsoft Graph..."

    [[ -z "${AZURE_TENANT_ID:-}" ]] && { log_warn "AZURE_TENANT_ID not set — skipping Graph report."; return; }
    [[ -z "${AZURE_CLIENT_ID:-}" ]] && { log_warn "AZURE_CLIENT_ID not set — skipping Graph report."; return; }
    [[ -z "${AZURE_CLIENT_SECRET:-}" ]] && { log_warn "AZURE_CLIENT_SECRET not set — skipping Graph report."; return; }

    # Get access token
    local token
    token=$(curl -sf -X POST \
        "https://login.microsoftonline.com/${AZURE_TENANT_ID}/oauth2/v2.0/token" \
        -d "client_id=${AZURE_CLIENT_ID}" \
        -d "client_secret=${AZURE_CLIENT_SECRET}" \
        -d "scope=https://graph.microsoft.com/.default" \
        -d "grant_type=client_credentials" \
        | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])" 2>/dev/null) || {
        log_warn "Could not retrieve Graph token — skipping report."
        return
    }

    # Load status vars
    source /var/it-automation/baseline-status.env 2>/dev/null || true

    local hostname serial macos_version timestamp
    hostname=$(hostname)
    serial=$(system_profiler SPHardwareDataType | awk '/Serial Number/{print $4}')
    macos_version=$(sw_vers -productVersion)
    timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    local payload
    payload=$(cat <<EOF
{
  "hostname": "${hostname}",
  "serial": "${serial}",
  "macosVersion": "${macos_version}",
  "assignedUser": "${DEVICE_OWNER_UPN:-unknown}",
  "mdmEnrolled": "${MDM_ENROLLED:-unknown}",
  "fileVault": "${FILEVAULT:-unknown}",
  "sip": "${SIP:-unknown}",
  "gatekeeper": "${GATEKEEPER:-unknown}",
  "firewall": "${FIREWALL:-unknown}",
  "screenLock": "${SCREEN_LOCK:-unknown}",
  "autoUpdates": "${AUTO_UPDATES:-unknown}",
  "mdeStatus": "${MDE:-unknown}",
  "baselineTimestamp": "${timestamp}",
  "scriptVersion": "${SCRIPT_VERSION}"
}
EOF
)

    # Log payload (mask no sensitive data here)
    log "Baseline report payload prepared for ${hostname}."

    if [[ "$DRY_RUN" == true ]]; then
        log "[DRY-RUN] Would POST baseline report to Graph / SharePoint."
        return
    fi

    # Post to SharePoint list if site ID is configured
    if [[ -n "${IT_SHAREPOINT_SITE:-}" ]]; then
        curl -sf -X POST \
            "https://graph.microsoft.com/v1.0/sites/${IT_SHAREPOINT_SITE}/lists/MacOSBaseline/items" \
            -H "Authorization: Bearer ${token}" \
            -H "Content-Type: application/json" \
            -d "{\"fields\": ${payload}}" > /dev/null && \
            log_ok "Baseline report posted to SharePoint." || \
            log_warn "SharePoint post failed — status saved locally only."
    fi
}

# ── Mark baseline complete ─────────────────────────────────────────────────────
mark_complete() {
    run_or_dry "Write baseline marker file" bash -c "echo '${SCRIPT_VERSION}|$(date -u +%Y-%m-%dT%H:%M:%SZ)' > '${BASELINE_MARKER}'"
    log_ok "Baseline marker written: ${BASELINE_MARKER}"
}

# ── Cleanup ────────────────────────────────────────────────────────────────────
cleanup() {
    local code=$?
    [[ $code -ne 0 ]] && log_err "Script exited with code ${code}."
    log "Log: ${LOG_FILE}"
}
trap cleanup EXIT

# ── Entry Point ────────────────────────────────────────────────────────────────
setup

# Reset status file
rm -f /var/it-automation/baseline-status.env
touch /var/it-automation/baseline-status.env

check_mdm_enrolment
check_filevault
check_sip
check_gatekeeper
check_firewall
check_screen_lock
check_auto_updates
check_mde
report_to_graph
mark_complete

log "============================================"
log_ok "macOS baseline onboarding complete."
log "============================================"
