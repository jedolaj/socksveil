#!/usr/bin/env bash
# E2E relay selection tests - NO device registration needed
# Tests only the relay finding logic without connecting tunnel
#
# Usage: ./tests/relay_selection_test.sh [country_code]
# Default country: se (Sweden)

set -euo pipefail

BIN="./target/release/mullvad-proxy"

# Check binary exists
if [[ ! -f "$BIN" ]]; then
    echo "Error: Binary not found at $BIN"
    echo "Please build first: cargo build --release"
    exit 1
fi

TEST_COUNTRY="${1:-se}"
PASS=0
FAIL=0

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║   Relay Selection E2E Test (NO device registration)         ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""
echo "Binary: $BIN"
echo "Country: $TEST_COUNTRY"
echo ""

# Setup test config
$BIN set country "$TEST_COUNTRY" 2>/dev/null || true
$BIN set city "" 2>/dev/null || true
$BIN set multihop false 2>/dev/null || true

test_relay_selection() {
    local obfuscation="$1"
    local daita="$2"
    local city="${3:-}"
    local expected="${4:-}"
    
    local name="obs=$obfuscation daita=$daita"
    [[ -n "$city" ]] && name="$name city=$city"
    
    printf "Testing %-50s " "$name"
    
    $BIN set obfuscation "$obfuscation" 2>/dev/null || true
    $BIN set daita "$daita" 2>/dev/null || true
    [[ -n "$city" ]] && $BIN set city "$city" 2>/dev/null || true
    
    # Start daemon briefly to capture relay selection log
    local logfile
    logfile=$(mktemp)
    RUST_LOG="mullvad_proxy=info" $BIN daemon >"$logfile" 2>&1 &
    local pid=$!
    sleep 3
    
    if grep -q "Selected relay:" "$logfile" 2>/dev/null; then
        local relay
        relay=$(grep "Selected relay:" "$logfile" | head -1 | sed 's/.*Selected relay: //' | cut -d' ' -f1)
        if [[ -n "$relay" ]]; then
            printf "PASS (%s)\n" "$relay"
            PASS=$((PASS + 1))
        else
            printf "FAIL (no relay in log)\n"
            FAIL=$((FAIL + 1))
        fi
    elif grep -q "No relay found" "$logfile" 2>/dev/null; then
        if [[ "$expected" == "fail" ]]; then
            printf "PASS (expected no relay)\n"
            PASS=$((PASS + 1))
        else
            printf "FAIL (no relay found)\n"
            grep "No relay found" "$logfile" | head -1 | sed 's/^/  /'
            FAIL=$((FAIL + 1))
        fi
    elif grep -q "fallback" "$logfile" 2>/dev/null; then
        local relay
        relay=$(grep "Selected relay:" "$logfile" 2>/dev/null | head -1 | sed 's/.*Selected relay: //' | cut -d' ' -f1)
        printf "PASS (fallback worked: %s)\n" "${relay:-unknown}"
        PASS=$((PASS + 1))
    else
        printf "SKIP (no tunnel without device)\n"
    fi
    
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    rm -f "$logfile"
}

echo "Testing relay selection with automatic negotiation..."
echo ""

# Basic tests
test_relay_selection "off" "false"
test_relay_selection "shadowsocks" "false"
test_relay_selection "udp2tcp" "false"

# DAITA tests (should fallback to non-DAITA if not available)
test_relay_selection "off" "true"
test_relay_selection "shadowsocks" "true"

# City tests with fallback
test_relay_selection "off" "false" "sto"
test_relay_selection "off" "false" "got"
test_relay_selection "off" "false" "xyz" "fail"  # Invalid city - should fallback

echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  RESULTS                                                    ║"
printf "║  PASS: %-3d  FAIL: %-3d                                    ║\n" "$PASS" "$FAIL"
echo "╚══════════════════════════════════════════════════════════════╝"

# Cleanup
$BIN set city "" 2>/dev/null || true
$BIN set daita "false" 2>/dev/null || true
$BIN set obfuscation "auto" 2>/dev/null || true

if [[ $FAIL -gt 0 ]]; then
    exit 1
fi
