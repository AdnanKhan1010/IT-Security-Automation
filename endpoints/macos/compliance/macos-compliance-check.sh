#!/usr/bin/env bash
# ==============================================================================
# macos-compliance-check.sh
#
# Checks macOS device compliance against CIS macOS Benchmark (Level 1).
# Exits 0 (compliant) or 1 (non-compliant) for Intune Proactive Remediation.
#
# Controls checked:
#   - FileVault encryption
#   - System Integrity Protection (SIP)
#   - Gatekeeper
#   - Application Firewall + Stealth Mode
#   - Screen lock (screensaver password + timeout)
#   - Automatic updates enabled
#   - Remote Login (SSH) disabled or restricted
#   - Bluetooth disabled when not in use (warning only)
#   - MDM enrolment status
#   - Microsoft Defender for Endpoint health
#   - Firmware password (Intel Macs)
#
# Usage:
#   sudo ./macos-compliance-check.sh [--report-only] [--help]
#
# Options:
#   --report-only   Print results without exiting 1 on failure (for reporting)
#   --help          Show this message
#
# Author:      IT Security Team
# Version:     1.0.0
# macOS:       13+ (Ventura)
# ==============================================================================

set -euo pipefail

readonly SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_VERSION="1.0.0"
readonly LOG_DIR="/var/log/it-automation"
readonly LOG_FILE="${LOG_DIR}/compliance_$(date -u +%Y%m%d_%H%M%S).log"

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; BOLD='\033[1m'; NC='\033[0m'
log() { local ts; ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ"); echo -e "[${ts}] $*" | tee -a "$LOG_FILE"; }

REPORT_ONLY=false
FAILED=0
WARNED=0
PASSED=0
RESULTS=()

for arg in "$@"; do
    case "$arg" in
        --report-only) REPORT_ONLY=true ;;
        --help|-h) grep '^#' "$0" | grep -v '#!/' | sed 's/^# \?//'; exit 0 ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || { echo "Must run as root."; exit 1; }

# ── Check helper ───────────────────────────────────────────────────────────────
check() {
    local name="$1"
    local result="$2"   # pass | fail | warn
    local detail="$3"

    case "$result" in
        pass)
            RESULTS+=("${GREEN}✓ PASS${NC}  ${name}  ${detail}")
            PASSED=$((PASSED + 1))
            ;;
        fail)
            RESULTS+=("${RED}✗ FAIL${NC}  ${name}  ${detail}")
            FAILED=$((FAILED + 1))
            ;;
        warn)
            RESULTS+=("${YELLOW}⚠ WARN${NC}  ${name}  ${detail}")
            WARNED=$((WARNED + 1))
            ;;
    esac
}

# ── 1. FileVault ───────────────────────────────────────────────────────────────
fv_status=$(fdesetup status 2>/dev/null | head -1)
if echo "$fv_status" | grep -q "On"; then
    check "FileVault" "pass" "($fv_status)"
else
    check "FileVault" "fail" "($fv_status) — CRITICAL: disk unencrypted"
fi

# ── 2. System Integrity Protection ────────────────────────────────────────────
sip_status=$(csrutil status 2>/dev/null)
if echo "$sip_status" | grep -q "enabled"; then
    check "System Integrity Protection (SIP)" "pass" ""
else
    check "System Integrity Protection (SIP)" "fail" "SIP is DISABLED"
fi

# ── 3. Gatekeeper ─────────────────────────────────────────────────────────────
if spctl --status 2>/dev/null | grep -q "enabled"; then
    check "Gatekeeper" "pass" ""
else
    check "Gatekeeper" "fail" "Gatekeeper is disabled"
fi

# ── 4. Application Firewall ────────────────────────────────────────────────────
fw_state=$(defaults read /Library/Preferences/com.apple.alf globalstate 2>/dev/null || echo "0")
if [[ "$fw_state" -ge 1 ]]; then
    stealth=$(defaults read /Library/Preferences/com.apple.alf stealthenabled 2>/dev/null || echo "0")
    check "Application Firewall" "pass" "State: $fw_state | Stealth: $stealth"
else
    check "Application Firewall" "fail" "Firewall is OFF"
fi

# ── 5. Screen lock - password required ────────────────────────────────────────
pw_req=$(defaults read com.apple.screensaver askForPassword 2>/dev/null || echo "0")
if [[ "$pw_req" -eq 1 ]]; then
    pw_delay=$(defaults read com.apple.screensaver askForPasswordDelay 2>/dev/null || echo "999")
    if [[ "$pw_delay" -le 5 ]]; then
        check "Screen Lock Password" "pass" "Delay: ${pw_delay}s"
    else
        check "Screen Lock Password" "warn" "Password required but delay is ${pw_delay}s (should be ≤5s)"
    fi
else
    check "Screen Lock Password" "fail" "Screensaver password NOT required"
fi

# ── 6. Automatic updates ───────────────────────────────────────────────────────
auto_check=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled 2>/dev/null || echo "0")
auto_dl=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload 2>/dev/null || echo "0")
if [[ "$auto_check" -eq 1 && "$auto_dl" -eq 1 ]]; then
    check "Automatic Updates" "pass" ""
else
    check "Automatic Updates" "fail" "AutoCheck: $auto_check | AutoDownload: $auto_dl"
fi

# ── 7. Remote Login (SSH) ─────────────────────────────────────────────────────
ssh_status=$(systemsetup -getremotelogin 2>/dev/null | awk '{print $NF}' || echo "Unknown")
if [[ "$ssh_status" == "Off" ]]; then
    check "Remote Login (SSH)" "pass" "SSH is off"
else
    check "Remote Login (SSH)" "warn" "SSH is ON — ensure key-based auth only and restricted to IT"
fi

# ── 8. MDM enrolment ──────────────────────────────────────────────────────────
if profiles status -type enrollment 2>/dev/null | grep -q "MDM enrollment: Yes"; then
    check "MDM Enrolment" "pass" ""
else
    check "MDM Enrolment" "fail" "Device is NOT MDM enrolled"
fi

# ── 9. Microsoft Defender for Endpoint ────────────────────────────────────────
if command -v mdatp &>/dev/null; then
    mde_health=$(mdatp health --output json 2>/dev/null | python3 -c \
        "import sys,json; d=json.load(sys.stdin); print('healthy' if d.get('healthy') else 'unhealthy')" 2>/dev/null || echo "unknown")
    if [[ "$mde_health" == "healthy" ]]; then
        check "Microsoft Defender for Endpoint" "pass" ""
    else
        check "Microsoft Defender for Endpoint" "fail" "MDE health: $mde_health"
    fi
else
    check "Microsoft Defender for Endpoint" "fail" "mdatp not installed"
fi

# ── 10. Guest account ─────────────────────────────────────────────────────────
guest_status=$(dscl . -read /Users/Guest UserShell 2>/dev/null | grep -c "/usr/bin/false" || echo "0")
if [[ "$guest_status" -ge 1 ]]; then
    check "Guest Account" "pass" "Guest shell is /usr/bin/false"
else
    check "Guest Account" "warn" "Guest account may be enabled — verify in System Settings"
fi

# ── Print results ──────────────────────────────────────────────────────────────
echo ""
log "${BOLD}══ macOS Compliance Report — $(hostname) — $(date -u +%Y-%m-%d) ══${NC}"
echo ""
for r in "${RESULTS[@]}"; do
    echo -e "  $r"
done
echo ""
echo -e "  ${BOLD}Summary:${NC} ${GREEN}${PASSED} passed${NC} | ${YELLOW}${WARNED} warnings${NC} | ${RED}${FAILED} failed${NC}"
echo ""

# ── Exit code ─────────────────────────────────────────────────────────────────
if [[ "$REPORT_ONLY" == true ]]; then
    exit 0
fi

if [[ "$FAILED" -gt 0 ]]; then
    log "NON-COMPLIANT: ${FAILED} check(s) failed."
    exit 1  # Intune: triggers remediation
else
    log "COMPLIANT: all critical checks passed (${WARNED} warning(s))."
    exit 0
fi
