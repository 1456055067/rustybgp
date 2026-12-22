#!/bin/bash
# RFC 8538 Hard Reset for administrative Ceases under the N-bit.
#
# Topology:
#   [frr-peer (AS 65002, GR, N-bit)] <--> [router-rusty (AS 65001, GR,
#                                           notification-enabled: N-bit)]
#
# frr-peer advertises 192.168.10.0/24 and 192.168.20.0/24; rustybgp
# originates 10.100.0.0/24. Both sides set the RFC 8538 N-bit, so it is
# negotiated, and each side is the GR helper of the other.
#
# Under the N-bit a NOTIFICATION other than Hard Reset is graceful: the
# receiver keeps the sender's routes as stale (RFC 8538 §3.1, §4). The
# administrative Ceases below end the session for good, and rustybgp flushes
# FRR's routes, so rustybgp must send them as Hard Reset (Cease 6/9) carrying
# the original Cease (RFC 8538 §3.1, §5.1; RFC 4486), and FRR must then
# flush rustybgp's route instead of keeping it stale for rustybgp's Restart
# Time (120 s) (§3.2).
#
# Tests:
#   1. Session establishes; routes in both directions; FRR reports the
#      N-bit received from rustybgp.
#   2. `gobgp neighbor <frr> disable` (DisablePeer): FRR receives a Hard
#      Reset carrying 6/2 ("0602 true") and holds no route from rustybgp;
#      rustybgp holds no route from FRR.
#   3. `enable`: the session comes back and FRR re-learns 10.100.0.0/24.
#   4. `gobgp neighbor <frr> reset` (ResetPeer, hard): a Hard Reset carrying
#      Administrative Reset 6/4 ("0604 true"); FRR flushes; the session
#      comes back.
#   5. `gobgp neighbor del <frr>` (DeletePeer): a Hard Reset carrying Peer
#      De-configured 6/3 ("0603 true"); FRR flushes.
#
# rustybgp is passive for FRR: FRR reconnects after it has processed each
# NOTIFICATION, so an immediate reconnect from rustybgp cannot overtake it
# (see rustybgp.yaml).
#
# FRR records the encapsulated code/subcode of a received Hard Reset as
# lastErrorCodeSubcode and sets lastNotificationHardReset (as in
# graceful-restart-prefix-limit, test 5).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"
source ../shared/helpers.sh

FRR=gr-hr-frr
RUSTY=gr-hr-rusty
RUSTY_ADDR=172.30.52.1
FRR_ADDR=172.30.52.2
RUSTY_PREFIX=10.100.0.0/24
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }

cleanup() {
    echo ""
    echo "Cleaning up..."
    docker compose down --volumes --remove-orphans 2>/dev/null || true
}
trap cleanup EXIT

frr_neighbor_json() {
    docker exec "$FRR" vtysh -c "show bgp neighbor $RUSTY_ADDR json" 2>/dev/null || echo '{}'
}

# FRR's count of dropped Established sessions to rustybgp.
frr_dropped() {
    frr_neighbor_json \
        | jq -r --arg nb "$RUSTY_ADDR" '.[$nb].connectionsDropped // 0' 2>/dev/null || echo 0
}

# FRR's last NOTIFICATION with rustybgp as "<code><subcode> <hard-reset>",
# e.g. "0602 true".
frr_last_notification() {
    frr_neighbor_json \
        | jq -r --arg nb "$RUSTY_ADDR" \
            '.[$nb] | "\(.lastErrorCodeSubcode // "none") \(.lastNotificationHardReset | if . == null then "none" else tostring end)"' \
            2>/dev/null || echo "none none"
}

frr_last_reset() {
    frr_neighbor_json \
        | jq -r --arg nb "$RUSTY_ADDR" '.[$nb].lastResetDueTo // empty' 2>/dev/null || true
}

# The N-bit FRR received from rustybgp (FRR's gracefulRestartInfo.nBit).
frr_n_bit() {
    frr_neighbor_json \
        | jq -r '[.. | objects | select(has("nBit")) | .nBit] | first | if . == null then "unknown" else tostring end' \
            2>/dev/null || echo unknown
}

# FRR's paths for rustybgp's prefix as "<paths> <stale>".
frr_rusty_route() {
    docker exec "$FRR" vtysh -c "show bgp ipv4 unicast json" 2>/dev/null \
        | jq -r --arg p "$RUSTY_PREFIX" \
            '(.routes[$p] // []) as $r | "\($r | length) \([$r[] | select(.stale == true)] | length)"' \
            2>/dev/null || echo "? ?"
}

# rustybgp's IPv4 routes from FRR (gobgp: '*>' active, 'S' stale), its own
# route excluded.
rusty_frr_routes() {
    docker exec "$RUSTY" gobgp global rib -a ipv4 2>/dev/null \
        | { grep -E "^[*S]" || true; } | { grep -F "192.168." || true; } | wc -l | tr -d ' '
}

wait_established() {
    for i in $(seq 1 90); do
        if [ "$(frr_bgp_state "$FRR" "$RUSTY_ADDR")" = "Established" ]; then
            echo "Session established after ${i}s"
            return 0
        fi
        sleep 1
    done
    return 1
}

# Waits until FRR holds rustybgp's route, not stale, and rustybgp holds
# FRR's two routes.
wait_routes() {
    for i in $(seq 1 60); do
        if [ "$(frr_rusty_route)" = "1 0" ] && [ "$(rusty_frr_routes)" -eq 2 ]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# Runs an administrative action on rustybgp and checks what FRR saw:
#   $1  label
#   $2  expected FRR last NOTIFICATION, e.g. "0602 true"
#   $@  gobgp arguments
admin_cease() {
    local label=$1 want=$2
    shift 2
    local before got route i
    before=$(frr_dropped)
    if ! docker exec "$RUSTY" gobgp "$@"; then
        fail "$label: gobgp $* failed"
    fi
    got="none none"
    for i in $(seq 1 40); do
        if [ "$(frr_dropped)" -gt "$before" ]; then
            got=$(frr_last_notification)
            break
        fi
        sleep 0.25
    done
    if [ "$got" = "$want" ]; then
        pass "$label: FRR received a Hard Reset carrying ${want%% *} ($got)"
    else
        fail "$label: expected FRR last NOTIFICATION '$want', got '$got' (dropped $before -> $(frr_dropped), $(frr_last_reset))"
    fi
    # RFC 8538 §3.2: after a Hard Reset FRR deletes rustybgp's routes at once
    # instead of keeping them stale for rustybgp's Restart Time (120 s).
    route="? ?"
    for i in $(seq 1 10); do
        route=$(frr_rusty_route)
        [ "$route" = "0 0" ] && break
        sleep 0.5
    done
    if [ "$route" = "0 0" ]; then
        pass "$label: FRR flushed $RUSTY_PREFIX (no stale route)"
    else
        fail "$label: FRR still holds $RUSTY_PREFIX 5 s after the Cease (paths/stale: $route)"
    fi
}

echo "=== RFC 8538 Hard Reset for administrative Ceases under the N-bit ==="
echo ""

echo "Building and starting containers..."
docker compose up -d --build 2>&1

# --- Test 1 ---
echo ""
echo "Waiting for BGP session to establish..."
if wait_established; then
    pass "BGP session established"
else
    fail "BGP session established"
fi
if wait_routes; then
    pass "routes in both directions (FRR: $RUSTY_PREFIX, rustybgp: 2 routes)"
else
    fail "routes not exchanged (FRR paths/stale for $RUSTY_PREFIX: $(frr_rusty_route), rustybgp routes from FRR: $(rusty_frr_routes))"
fi
NBIT=$(frr_n_bit)
if [ "$NBIT" = "true" ]; then
    pass "FRR received the N-bit from rustybgp"
else
    fail "FRR did not report the N-bit from rustybgp (nBit: $NBIT)"
    frr_neighbor_json | jq --arg nb "$RUSTY_ADDR" '.[$nb].gracefulRestartInfo' 2>/dev/null || true
fi

# --- Test 2 ---
echo ""
echo "DisablePeer (gobgp neighbor $FRR_ADDR disable)..."
admin_cease "DisablePeer" "0602 true" neighbor "$FRR_ADDR" disable
N=$(rusty_frr_routes)
if [ "$N" -eq 0 ]; then
    pass "DisablePeer: rustybgp holds no route from FRR"
else
    fail "DisablePeer: rustybgp still holds $N routes from FRR"
fi

# --- Test 3 ---
echo ""
echo "EnablePeer (gobgp neighbor $FRR_ADDR enable)..."
docker exec "$RUSTY" gobgp neighbor "$FRR_ADDR" enable || fail "gobgp enable failed"
if wait_established && wait_routes; then
    pass "session and routes back after enable"
else
    fail "session or routes not back after enable (state $(frr_bgp_state "$FRR" "$RUSTY_ADDR"), FRR $(frr_rusty_route), rustybgp $(rusty_frr_routes))"
fi

# --- Test 4 ---
echo ""
echo "ResetPeer (gobgp neighbor $FRR_ADDR reset)..."
admin_cease "ResetPeer" "0604 true" neighbor "$FRR_ADDR" reset
if wait_established && wait_routes; then
    pass "session and routes back after reset"
else
    fail "session or routes not back after reset (state $(frr_bgp_state "$FRR" "$RUSTY_ADDR"), FRR $(frr_rusty_route), rustybgp $(rusty_frr_routes))"
fi

# --- Test 5 ---
echo ""
echo "DeletePeer (gobgp neighbor del $FRR_ADDR)..."
admin_cease "DeletePeer" "0603 true" neighbor del "$FRR_ADDR"

# --- Summary ---
echo ""
echo "--- FRR view of rustybgp ---"
frr_neighbor_json | jq --arg nb "$RUSTY_ADDR" \
    '.[$nb] | {bgpState, connectionsDropped, lastErrorCodeSubcode, lastNotificationHardReset, lastResetDueTo, gracefulRestartInfo}' \
    2>/dev/null || true
echo ""
echo "--- FRR IPv4 table ---"
docker exec "$FRR" vtysh -c "show bgp ipv4 unicast" 2>/dev/null || true
echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="

if [ "$FAIL" -gt 0 ]; then
    echo ""
    echo "--- rustybgpd logs (last 30 lines) ---"
    docker logs "$RUSTY" 2>&1 | tail -30
    exit 1
fi
