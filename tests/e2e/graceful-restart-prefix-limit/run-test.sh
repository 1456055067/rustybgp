#!/bin/bash
# RFC 4486 §4 max-prefixes across an RFC 4724 Graceful Restart reconnect
# (helper side).
#
# Topology:
#   [frr-peer (AS 65002, GR)] <--> [router-rusty (AS 65001, GR helper,
#                                    IPv4 max-prefixes 2 for frr-peer)]
#
# frr-peer advertises 192.168.10.0/24 and 192.168.20.0/24 (at the limit).
#
# Tests:
#   1. Session establishes; 2 routes, no stale route.
#   2. frr-peer killed (SIGKILL): the routes are kept as stale.
#   3. frr-peer restarts and re-sends both prefixes: session up, no stale
#      route after End-of-RIB.
#   4. frr-peer withdraws 192.168.10.0/24, then announces 192.168.30.0/24.
#      The session must stay up: the re-sent prefixes replaced their stale
#      paths, so before the fix the withdraw wrapped the prefix counter and
#      the new prefix caused a spurious Cease 6/1.
#   5. frr-peer announces a third prefix, 192.168.40.0/24: the limit of 2
#      is still enforced (the session is reset). Both sides set the RFC 8538
#      N-bit, so rustybgp must send Cease/Hard Reset (6/9) carrying Cease
#      6/1 (RFC 8538 §3.1, §5.1; RFC 4486 §4): FRR reports the inner 6/1 as
#      the last NOTIFICATION, flagged as a Hard Reset.
#   6. frr-peer withdraws 192.168.30.0/24 and 192.168.40.0/24 and announces
#      192.168.50.0/24 (2 prefixes, within the limit, a set that differs
#      from the one held before the reset). The Hard Reset flushed the old
#      routes, so the next session starts at 0: it must come up, stay
#      Established and hold exactly {192.168.20.0/24, 192.168.50.0/24}.
#      Before the fix the Cease kept the routes as stale, they counted
#      against the next session, and every reconnect was refused again.
#   7. frr-peer is killed again (2 stale routes) and restarts with the wrong
#      local AS (frr-bad-open.conf, AS 65003), so every reconnect fails at
#      OPEN (Bad Peer AS) and the session never reaches Established. The
#      stale routes must still be removed when FRR's Restart Time (30 s)
#      runs out (RFC 4724 §4.2). Before the fix the first failed OPEN
#      cancelled the restart timer and the stale routes stayed forever.
#
# SIGKILL is used instead of SIGTERM: on SIGTERM FRR sends Cease/
# Administrative Shutdown, as a Hard Reset under the N-bit, which ends GR
# instead of triggering helper mode (RFC 4724; RFC 8538 §3.2).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"
source ../shared/helpers.sh

FRR=gr-pl-frr
RUSTY=gr-pl-rusty
RUSTY_ADDR=172.30.51.1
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

# gobgp output: '*>' active, 'S' stale. See graceful-restart-helper.
rusty_rib_count() {
    docker exec "$RUSTY" gobgp global rib -a ipv4 2>/dev/null \
        | { grep -E "^[*S]" || true; } | wc -l | tr -d ' '
}

rusty_stale_count() {
    docker exec "$RUSTY" gobgp global rib -a ipv4 2>/dev/null \
        | { grep -E "^S" || true; } | wc -l | tr -d ' '
}

rusty_has_prefix() {
    docker exec "$RUSTY" gobgp global rib -a ipv4 2>/dev/null \
        | { grep -F " $1 " || true; } | wc -l | tr -d ' '
}

# FRR's count of dropped sessions to rustybgp (a Cease increments it).
frr_dropped() {
    docker exec "$FRR" vtysh -c "show bgp neighbor $RUSTY_ADDR json" 2>/dev/null \
        | jq -r --arg nb "$RUSTY_ADDR" '.[$nb].connectionsDropped // 0' 2>/dev/null || echo 0
}

# NOTIFICATIONs rustybgp sent to frr-peer (gobgp "Message statistics").
rusty_notifications_sent() {
    docker exec "$RUSTY" gobgp neighbor 172.30.51.2 2>/dev/null \
        | awk '/Notifications?:/ {n = $2} END {print n + 0}'
}

frr_last_reset() {
    docker exec "$FRR" vtysh -c "show bgp neighbor $RUSTY_ADDR json" 2>/dev/null \
        | jq -r --arg nb "$RUSTY_ADDR" '.[$nb].lastResetDueTo // empty' 2>/dev/null || true
}

# FRR's last NOTIFICATION with rustybgp as "<code><subcode> <hard-reset>",
# e.g. "0601 true". For a received Hard Reset FRR records the encapsulated
# code/subcode (RFC 8538 §3.1) and sets lastNotificationHardReset.
frr_last_notification() {
    docker exec "$FRR" vtysh -c "show bgp neighbor $RUSTY_ADDR json" 2>/dev/null \
        | jq -r --arg nb "$RUSTY_ADDR" \
            '.[$nb] | "\(.lastErrorCodeSubcode // "none") \(.lastNotificationHardReset | if . == null then "none" else tostring end)"' \
            2>/dev/null || echo "none none"
}

# rustybgp's IPv4 prefixes from frr-peer, sorted, space separated.
rusty_prefixes() {
    docker exec "$RUSTY" gobgp global rib -a ipv4 2>/dev/null \
        | awk '/^[*S]/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9.]+\/[0-9]+$/) { print $i; break } }' \
        | sort | tr '\n' ' ' | sed 's/ $//'
}

frr_networks() {
    local args=(-c "configure terminal" -c "router bgp 65002" -c "address-family ipv4 unicast")
    for cmd in "$@"; do
        args+=(-c "$cmd")
    done
    docker exec "$FRR" vtysh "${args[@]}" >/dev/null
}

frr_network() {
    docker exec "$FRR" vtysh -c "configure terminal" -c "router bgp 65002" \
        -c "address-family ipv4 unicast" -c "$1" >/dev/null
}

wait_established() {
    for i in $(seq 1 60); do
        if [ "$(frr_bgp_state "$FRR" "$RUSTY_ADDR")" = "Established" ]; then
            echo "Session established after ${i}s"
            return 0
        fi
        sleep 1
    done
    return 1
}

echo "=== RFC 4486 max-prefixes across RFC 4724 GR reconnect (helper) ==="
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
sleep 3
COUNT=$(rusty_rib_count)
if [ "$COUNT" -eq 2 ]; then
    pass "2 routes at the limit of 2"
else
    fail "expected 2 routes, got $COUNT"
fi

# --- Test 2 ---
echo ""
echo "Killing frr-peer (SIGKILL)..."
docker compose kill frr-peer
sleep 5
STALE=$(rusty_stale_count)
if [ "$STALE" -eq 2 ]; then
    pass "2 routes kept as stale"
else
    fail "expected 2 stale routes, got $STALE"
fi

# --- Test 3 ---
echo ""
echo "Restarting frr-peer..."
docker compose up -d frr-peer
if wait_established; then
    pass "Session re-established after GR restart"
else
    fail "Session re-established after GR restart"
fi
sleep 10
STALE=$(rusty_stale_count)
COUNT=$(rusty_rib_count)
if [ "$STALE" -eq 0 ] && [ "$COUNT" -eq 2 ]; then
    pass "re-sent routes replaced the stale ones (2 active)"
else
    fail "expected 2 active and 0 stale, got $COUNT total, $STALE stale"
fi
DROPPED_BEFORE=$(frr_dropped)
NOTIF_BEFORE=$(rusty_notifications_sent)

# --- Test 4 ---
echo ""
echo "frr-peer withdraws 192.168.10.0/24, then announces 192.168.30.0/24..."
frr_network "no network 192.168.10.0/24"
sleep 3
COUNT=$(rusty_rib_count)
if [ "$COUNT" -eq 1 ]; then
    pass "withdraw after re-send applied (1 route)"
else
    fail "expected 1 route after the withdraw, got $COUNT"
fi
frr_network "network 192.168.30.0/24"
sleep 5
DROPPED_AFTER=$(frr_dropped)
NOTIF_AFTER=$(rusty_notifications_sent)
STATE=$(frr_bgp_state "$FRR" "$RUSTY_ADDR")
if [ "$DROPPED_AFTER" = "$DROPPED_BEFORE" ] && [ "$NOTIF_AFTER" = "$NOTIF_BEFORE" ] \
    && [ "$STATE" = "Established" ]; then
    pass "new prefix within the limit accepted, no Cease"
else
    fail "session reset after a prefix within the limit (dropped $DROPPED_BEFORE -> $DROPPED_AFTER, notifications sent $NOTIF_BEFORE -> $NOTIF_AFTER, state $STATE, last reset: $(frr_last_reset))"
fi
if [ "$(rusty_has_prefix 192.168.30.0/24)" -ge 1 ]; then
    pass "192.168.30.0/24 in the rustybgp RIB"
else
    fail "192.168.30.0/24 missing from the rustybgp RIB"
fi

# --- Test 5 ---
echo ""
echo "frr-peer announces a third prefix, 192.168.40.0/24..."
frr_network "network 192.168.40.0/24"
sleep 5
DROPPED_LIMIT=$(frr_dropped)
NOTIF_LIMIT=$(rusty_notifications_sent)
if [ "$DROPPED_LIMIT" -gt "$DROPPED_AFTER" ] && [ "$NOTIF_LIMIT" -gt "$NOTIF_AFTER" ]; then
    pass "third prefix exceeds the limit: rustybgp sent a NOTIFICATION, session reset ($(frr_last_reset))"
else
    fail "third prefix accepted over the limit of 2 (dropped $DROPPED_AFTER -> $DROPPED_LIMIT, notifications sent $NOTIF_AFTER -> $NOTIF_LIMIT)"
fi
# The Hard Reset flushes the peer's routes, so each reconnect starts at 0 and
# stores whichever 2 prefixes come first before the third is refused: check
# the limit, not which prefix was refused.
MAX_SEEN=0
for i in $(seq 1 5); do
    N=$(rusty_rib_count)
    [ "$N" -gt "$MAX_SEEN" ] && MAX_SEEN=$N
    sleep 1
done
if [ "$MAX_SEEN" -le 2 ]; then
    pass "never more than 2 routes stored while the peer sends 3 (max seen $MAX_SEEN)"
else
    fail "$MAX_SEEN routes stored over the limit of 2"
fi
# RFC 8538 §3.1 / §5.1, RFC 4486 §4: Hard Reset carrying Cease 6/1. The
# peer keeps reconnecting with 3 prefixes and is reset each time; poll in
# case another NOTIFICATION (e.g. a collision Cease) was the last one.
LAST_NOTIF="none none"
for i in $(seq 1 20); do
    LAST_NOTIF=$(frr_last_notification)
    [ "$LAST_NOTIF" = "0601 true" ] && break
    sleep 1
done
if [ "$LAST_NOTIF" = "0601 true" ]; then
    pass "max-prefix Cease sent as Hard Reset carrying 6/1 (FRR: $LAST_NOTIF)"
else
    fail "expected FRR lastErrorCodeSubcode 0601 with lastNotificationHardReset true, got '$LAST_NOTIF' ($(frr_last_reset))"
fi

# --- Test 6 ---
echo ""
echo "frr-peer withdraws 192.168.30.0/24 and 192.168.40.0/24, announces 192.168.50.0/24..."
frr_networks "no network 192.168.40.0/24" "no network 192.168.30.0/24" \
    "network 192.168.50.0/24"
WANT="192.168.20.0/24 192.168.50.0/24"
CONVERGED=0
# FRR's idle hold after repeated resets can reach 120 s.
for i in $(seq 1 180); do
    if [ "$(frr_bgp_state "$FRR" "$RUSTY_ADDR")" = "Established" ] \
        && [ "$(rusty_prefixes)" = "$WANT" ]; then
        CONVERGED=1
        echo "Converged after ${i}s"
        break
    fi
    sleep 1
done
if [ "$CONVERGED" -eq 1 ]; then
    pass "session up with the new set within the limit"
else
    fail "no convergence on the new set (state $(frr_bgp_state "$FRR" "$RUSTY_ADDR"), RIB '$(rusty_prefixes)', last NOTIFICATION $(frr_last_notification))"
fi
DROPPED_CHURN=$(frr_dropped)
NOTIF_CHURN=$(rusty_notifications_sent)
sleep 15
STATE=$(frr_bgp_state "$FRR" "$RUSTY_ADDR")
if [ "$STATE" = "Established" ] && [ "$(frr_dropped)" = "$DROPPED_CHURN" ] \
    && [ "$(rusty_notifications_sent)" = "$NOTIF_CHURN" ]; then
    pass "session stays Established, no further NOTIFICATION (15 s)"
else
    fail "session not stable (state $STATE, dropped $DROPPED_CHURN -> $(frr_dropped), notifications sent $NOTIF_CHURN -> $(rusty_notifications_sent))"
fi
GOT=$(rusty_prefixes)
STALE=$(rusty_stale_count)
if [ "$GOT" = "$WANT" ] && [ "$STALE" -eq 0 ]; then
    pass "RIB holds exactly $WANT, no stale route"
else
    fail "expected exactly '$WANT' and 0 stale, got '$GOT', $STALE stale"
fi

# --- Test 7 ---
# RFC 4724 §4.2 (also RFC 8538 §4.1): the stale routes MUST be deleted if the
# session is not re-established within the Restart Time. frr-peer restarts
# with the wrong local AS, so every reconnect fails at OPEN (rustybgp sends
# OPEN Message Error / Bad Peer AS); a connection that fails before
# Established must not cancel the restart timer.
echo ""
echo "Killing frr-peer (SIGKILL); it restarts as AS 65003, so its OPEN fails..."
NOTIF_KILL=$(rusty_notifications_sent)
docker compose kill frr-peer
KILLED_AT=$(date +%s)
sleep 3
STALE=$(rusty_stale_count)
if [ "$STALE" -eq 2 ]; then
    pass "2 routes kept as stale"
else
    fail "expected 2 stale routes after the kill, got $STALE"
fi
# A changed volume makes compose recreate the container with the new config.
FRR_CONF=frr-bad-open.conf docker compose up -d frr-peer
FAILED_AT=""
GONE_AT=""
ESTABLISHED_SEEN=0
# FRR's Restart Time is 30 s; allow 60 s more.
while [ $(($(date +%s) - KILLED_AT)) -lt 90 ]; do
    if [ "$(gobgp_bgp_state "$RUSTY" 172.30.51.2)" = "Established" ] \
        || [ "$(frr_bgp_state "$FRR" "$RUSTY_ADDR")" = "Established" ]; then
        ESTABLISHED_SEEN=1
    fi
    STALE=$(rusty_stale_count)
    if [ -z "$FAILED_AT" ] && [ "$STALE" -eq 2 ] \
        && [ "$(rusty_notifications_sent)" -gt "$NOTIF_KILL" ]; then
        FAILED_AT=$(($(date +%s) - KILLED_AT))
    fi
    if [ "$(rusty_rib_count)" -eq 0 ]; then
        GONE_AT=$(($(date +%s) - KILLED_AT))
        break
    fi
    sleep 1
done
if [ -n "$FAILED_AT" ]; then
    pass "reconnect failed before Established while the routes were stale (${FAILED_AT}s after the kill; FRR last NOTIFICATION: $(frr_last_notification))"
else
    fail "no failed reconnect seen while the routes were stale (notifications sent $NOTIF_KILL -> $(rusty_notifications_sent), FRR: $(frr_last_notification))"
fi
if [ -n "$GONE_AT" ]; then
    pass "stale routes removed after the Restart Time (${GONE_AT}s after the kill)"
else
    fail "stale routes kept past the Restart Time: $(rusty_rib_count) routes, $(rusty_stale_count) stale, 90s after the kill"
fi
# Keep watching for 10 s: the failing peer must never come up.
for i in $(seq 1 10); do
    if [ "$(gobgp_bgp_state "$RUSTY" 172.30.51.2)" = "Established" ] \
        || [ "$(frr_bgp_state "$FRR" "$RUSTY_ADDR")" = "Established" ]; then
        ESTABLISHED_SEEN=1
    fi
    sleep 1
done
# The stale routes are checked above; this checks only that the session
# stayed down.
if [ "$ESTABLISHED_SEEN" -eq 0 ]; then
    pass "session never Established with the failing peer (notifications sent $NOTIF_KILL -> $(rusty_notifications_sent), $(rusty_rib_count) routes)"
else
    fail "session Established with the wrong AS ($(rusty_rib_count) routes)"
fi

# --- Summary ---
echo ""
echo "--- RIB state at end of test ---"
docker exec "$RUSTY" gobgp global rib -a ipv4 2>/dev/null || true
echo ""
echo "--- rustybgp neighbor state ---"
docker exec "$RUSTY" gobgp neighbor 172.30.51.2 2>/dev/null || true
echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="

if [ "$FAIL" -gt 0 ]; then
    echo ""
    echo "--- rustybgpd logs (last 30 lines) ---"
    docker logs "$RUSTY" 2>&1 | tail -30
    exit 1
fi
