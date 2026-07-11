#!/usr/bin/env bash
# Enhanced E2E connection tests for all mullvad-proxy modes.
#
# Uses Sweden (se) as primary country - has DAITA, LWO, QUIC support.
# Tests various multihop entry points and city-specific connections.
#
# Exercises the full matrix of:
#   obfuscation: off, shadowsocks, udp2tcp
#   quantum_resistant: on, off
#   daita: on, off
#   multihop: on, off (with different entry countries)
#   cities: got, sto (Gothenburg, Stockholm)
#
# Requires: a valid Mullvad account logged in.
# Usage: ./tests/e2e_connections.sh [--quick] [--country=se|de|ch|nl]
#   --quick       only test the most important combos (12 tests instead of full matrix)
#   --country=XX  use specific country (default: se - Sweden)
#   --full        test all cities and all multihop combinations (extended mode)

set -euo pipefail

BIN="./target/release/mullvad-proxy"
CURL_TIMEOUT=15
DAEMON_WAIT=14  # seconds to wait for handshake + probe
LOG_LEVEL="mullvad_proxy=info,gotatun=info"

PASS=0
FAIL=0
SKIP=0
RESULTS=()

# Default settings
PRIMARY_COUNTRY="se"
QUICK=false
FULL=false

# Parse arguments
for arg in "$@"; do
    case "$arg" in
        --quick) QUICK=true ;;
        --country=*) PRIMARY_COUNTRY="${arg#*=}" ;;
        --full) FULL=true ;;
    esac
done

# --- helpers ---------------------------------------------------------------

cleanup() {
    $BIN stop 2>/dev/null || true
    sleep 0.5
}

set_config() {
    local key="$1" val="$2"
    $BIN set "$key" "$val" 2>/dev/null || true
}

run_test() {
    local name="$1"
    printf "\n━━━ %-60s " "$name"

    cleanup

    # Start daemon in foreground, capture output
    local logfile
    logfile=$(mktemp)
    RUST_LOG="$LOG_LEVEL" $BIN daemon >"$logfile" 2>&1 &
    local pid=$!

    # Wait for handshake probe to complete (or fail)
    sleep "$DAEMON_WAIT"

    # Check if daemon is still running
    if ! kill -0 "$pid" 2>/dev/null; then
        printf "FAIL (daemon crashed)\n"
        echo "  Log tail:"
        tail -5 "$logfile" | sed 's/^/    /'
        FAIL=$((FAIL + 1))
        RESULTS+=("FAIL  $name (daemon crashed)")
        rm -f "$logfile"
        return
    fi

    # Check handshake from log
    if grep -q "Handshake verified" "$logfile"; then
        # Try actual curl through proxy
        local body
        body=$(curl -s --max-time "$CURL_TIMEOUT" --socks5-hostname 127.0.0.1:1080 \
            https://am.i.mullvad.net/json 2>&1) || true

        if echo "$body" | grep -q '"mullvad_exit_ip":true'; then
            local host
            host=$(echo "$body" | grep -o '"mullvad_exit_ip_hostname":"[^"]*"' | cut -d'"' -f4)
            printf "PASS (%s)\n" "$host"
            PASS=$((PASS + 1))
            RESULTS+=("PASS  $name ($host)")
        else
            printf "FAIL (curl failed)\n"
            echo "  curl response: ${body:0:120}"
            FAIL=$((FAIL + 1))
            RESULTS+=("FAIL  $name (curl failed)")
        fi
    elif grep -q "Handshake probe timed out" "$logfile"; then
        printf "FAIL (handshake timeout)\n"
        grep -E "(WARN|ERROR)" "$logfile" | tail -3 | sed 's/^/    /'
        FAIL=$((FAIL + 1))
        RESULTS+=("FAIL  $name (handshake timeout)")
    elif grep -q "Handshake probe failed" "$logfile"; then
        local err
        err=$(grep "Handshake probe failed" "$logfile" | head -1 | sed 's/.*failed: //')
        printf "FAIL (%s)\n" "${err:0:60}"
        FAIL=$((FAIL + 1))
        RESULTS+=("FAIL  $name (${err:0:60})")
    elif grep -q "No relay found" "$logfile"; then
        printf "SKIP (no relay)\n"
        SKIP=$((SKIP + 1))
        RESULTS+=("SKIP  $name (no matching relay)")
    else
        printf "FAIL (unknown)\n"
        tail -5 "$logfile" | sed 's/^/    /'
        FAIL=$((FAIL + 1))
        RESULTS+=("FAIL  $name (unknown)")
    fi

    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    rm -f "$logfile"
}

# --- test definitions ------------------------------------------------------

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║        mullvad-proxy E2E connection test suite              ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""
echo "Binary: $BIN"
echo "Country: $PRIMARY_COUNTRY (Sweden has DAITA + best coverage)"
echo "Mode:   $(if $QUICK; then echo "quick"; elif $FULL; then echo "extended (all combos)"; else echo "full matrix"; fi)"
echo ""

# Save original config and set primary country
cleanup
set_config country "$PRIMARY_COUNTRY"
set_config city ""  # Reset city to let it pick from all cities

# --- Matrix ----------------------------------------------------------------

# Helper to configure and run a test
test_combo() {
    local obs="$1" pq="$2" daita="$3" multihop="$4" mh_entry="${5:-}" city="${6:-}"

    local name="obs=$obs pq=$pq daita=$daita"
    if [[ -n "$city" ]]; then
        name="$name city=$city"
    fi
    if [[ "$multihop" == "true" && -n "$mh_entry" ]]; then
        name="$name multihop=$mh_entry"
    fi

    set_config obfuscation "$obs"
    set_config quantum-resistant "$pq"
    set_config daita "$daita"
    set_config multihop "$multihop"
    if [[ -n "$city" ]]; then
        set_config city "$city"
    else
        set_config city ""
    fi
    if [[ "$multihop" == "true" && -n "$mh_entry" ]]; then
        set_config multihop-entry "$mh_entry"
    fi

    run_test "$name"
}

if $QUICK; then
    # Quick mode: 12 key combos including DAITA and multihop
    echo "Quick mode: testing essential combinations..."
    echo ""
    
    # Basic obfuscation
    test_combo off          false false false
    test_combo shadowsocks  false false false  
    test_combo udp2tcp      false false false
    
    # With PQ
    test_combo shadowsocks  true  false false
    
    # With DAITA (Sweden has DAITA!)
    test_combo off          false true  false
    test_combo shadowsocks  false true  false
    
    # Multihop variants
    test_combo shadowsocks  false false true "de"
    test_combo off          false false true "de"
    test_combo shadowsocks  true  false true "de"
    
    # City-specific
    test_combo off          false false false "" "got"  # Gothenburg
    test_combo shadowsocks  false false false "" "sto"  # Stockholm
    
elif $FULL; then
    # Extended mode: test ALL combinations
    echo "Extended mode: testing all city combinations and multihop variants..."
    echo ""
    
    # All cities in primary country
    for city in "got" "mma" "sto"; do
        for obs in off shadowsocks udp2tcp; do
            for pq in false true; do
                for daita in false true; do
                    test_combo "$obs" "$pq" "$daita" false "" "$city"
                done
            done
        done
    done
    
    # Multihop with various entry points
    for mh_entry in de nl ch gb; do
        for obs in off shadowsocks udp2tcp; do
            for pq in false true; do
                test_combo "$obs" "$pq" false true "$mh_entry"
            done
        done
    done
    
    # DAITA + multihop (Sweden exit with DAITA entry)
    test_combo off         false true true "de"
    test_combo shadowsocks false true true "de"
    test_combo udp2tcp     false true true "de"
    
else
    # Full matrix: comprehensive but not exhaustive
    echo "Full matrix: testing all obfuscation × PQ × DAITA combinations..."
    echo ""
    
    # Main matrix: obfuscation × pq × daita
    for obs in off shadowsocks udp2tcp; do
        for pq in false true; do
            for daita in false true; do
                test_combo "$obs" "$pq" "$daita" false
            done
        done
    done

    # Multihop tests with different entry points
    echo ""
    echo "Testing multihop combinations..."
    echo ""
    
    for mh_entry in de nl ch; do
        test_combo shadowsocks false false true "$mh_entry"
        test_combo shadowsocks true  false true "$mh_entry"
        test_combo off         false false true "$mh_entry"
    done
    
    # DAITA + multihop (requires DAITA on exit relay - Sweden has it!)
    test_combo off         false true true "de"
    test_combo shadowsocks false true true "de"
    
    # QUIC obfuscation (if available)
    test_combo off         false false false ""  # Auto will try QUIC if available
fi

# --- Summary ---------------------------------------------------------------

cleanup

# Restore original settings
set_config obfuscation auto
set_config quantum-resistant false
set_config daita false
set_config multihop false
set_config city ""

echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  RESULTS                                                    ║"
echo "╠══════════════════════════════════════════════════════════════╣"
for r in "${RESULTS[@]}"; do
    printf "║  %-58s ║\n" "$r"
done
echo "╠══════════════════════════════════════════════════════════════╣"
printf "║  PASS: %-3d  FAIL: %-3d  SKIP: %-3d                          ║\n" "$PASS" "$FAIL" "$SKIP"
echo "╚══════════════════════════════════════════════════════════════╝"

if [[ $FAIL -gt 0 ]]; then
    exit 1
fi
