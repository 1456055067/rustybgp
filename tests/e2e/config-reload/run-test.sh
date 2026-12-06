#!/bin/bash
# Config reload (SIGHUP) End-to-End Test
#
# Topology:
#   [gobgp-a (AS 65002)] --eBGP-- [rusty (AS 65001)] --eBGP-- [gobgp-b (AS 65003)]
#      172.30.50.2                   172.30.50.1                  172.30.50.3
#
# rusty originates 10.0.1.0/24 and 10.0.2.0/24. Both GoBGP peers always
# have rusty configured. run-test.sh replaces rusty's config file and sends
# SIGHUP:
#
#   step1.toml: neighbor gobgp-a only, no policy, rib-shards = 2.
#   step2.toml: adds neighbor gobgp-b, and a global export policy that
#               rejects 10.0.2.0/24.
#   step3.toml: deletes neighbor gobgp-a, changes the hold time of
#               gobgp-b (a changed neighbor is not applied), and changes
#               rib-shards to 3 (startup-only, not applied).
#
# Test scenarios:
#   1. step1: gobgp-a is up and gets both routes. gobgp-b is not up. rusty
#      logs that it runs 2 RIB shards from the config file.
#   2. step2: gobgp-b comes up and gets only 10.0.1.0/24.
#   3. step2: gobgp-a keeps 10.0.2.0/24 (a reload does not run a soft reset)
#      and loses it after a soft reset out on rusty.
#   4. step3: the gobgp-a session goes down and rusty no longer has it.
#   5. step3: the gobgp-b session stays up (no flop), and rusty logs that
#      the change of gobgp-b is not applied.
#   6. step3: rusty logs that the rib-shards change is not applied, and no
#      generic "global is changed" line.
#   7. step4 (step2 with rib-shards = 0): the reload is refused as a whole;
#      gobgp-a stays down and gobgp-b stays up.
#   8. step5 (step3 with rib-shards = 2, the running value): no rib-shards
#      warning.
#   9. A second rustybgpd with --rib-shards 0 or 256, or with a config file
#      that sets rib-shards = 0 or 256 (also with a valid --rib-shards),
#      refuses to start.
#  10. A second rustybgpd (no neighbors, port 1790) logs the shard count and
#      its source: flag over key, flag alone, YAML key, and the default.
#  11. An explicit shard count below the default (one per cpu) logs one
#      warning: --rib-shards 1 when there are at least 2 cpus, and the
#      running rusty's rib-shards = 2 when there are more than 2. The
#      default logs none.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"
source ../shared/helpers.sh

PASS=0
FAIL=0

pass() {
    echo "  PASS: $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "  FAIL: $1"
    FAIL=$((FAIL + 1))
}

cleanup() {
    echo ""
    echo "Cleaning up..."
    docker compose down --volumes --remove-orphans 2>/dev/null || true
}
trap cleanup EXIT

RUSTY=172.30.50.1
GOBGP_A=172.30.50.2
GOBGP_B=172.30.50.3

# Replace rusty's config file with the given step and send SIGHUP.
reload() {
    docker exec rusty sh -c \
        "cp /etc/rustybgp/$1 /tmp/rustybgp.toml && kill -HUP \$(pidof rustybgpd)"
}

# has_route <container> <prefix>
has_route() {
    docker exec "$1" gobgp global rib 2>/dev/null | grep "$2" >/dev/null
}

# wait_for <seconds> <command...>: returns 0 once the command succeeds.
wait_for() {
    local max=$1
    shift
    for _ in $(seq 1 "$max"); do
        if "$@"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

established() {
    [ "$(gobgp_bgp_state "$1" "$RUSTY")" = "Established" ]
}

not_established() {
    ! established "$1"
}

no_route() {
    ! has_route "$1" "$2"
}

# rusty_logged <text>: rusty's log has <text> (fixed string).
rusty_logged() {
    docker logs rusty 2>&1 | grep -F -- "$1" >/dev/null
}

flops() {
    docker exec "$1" gobgp neighbor "$RUSTY" 2>/dev/null \
        | sed -n 's/.*Flops = \([0-9]*\).*/\1/p'
}

echo "=== Config Reload (SIGHUP) End-to-End Test ==="
echo ""

echo "Building and starting containers..."
docker compose up -d --build --force-recreate 2>&1

echo ""
echo "--- Step 1: gobgp-a only ---"

if wait_for 60 established gobgp-a; then
    pass "gobgp-a <-> rusty established"
else
    fail "gobgp-a <-> rusty established"
    docker logs rusty 2>&1 | tail -20
fi

if wait_for 30 has_route gobgp-a 10.0.2.0/24 && has_route gobgp-a 10.0.1.0/24; then
    pass "gobgp-a has 10.0.1.0/24 and 10.0.2.0/24"
else
    fail "gobgp-a has 10.0.1.0/24 and 10.0.2.0/24"
fi

if rusty_logged "RIB shards: 2 (from config rib-shards)"; then
    pass "rusty runs 2 RIB shards from the config file"
else
    fail "rusty runs 2 RIB shards from the config file"
    docker logs rusty 2>&1 | grep -F "RIB shards" || true
fi

if docker logs rusty 2>&1 | grep -E "RIB shards: 2 \(from config rib-shards\), [0-9]+ cpus; per-family destination limit up to 33554432 \(2 x 16777216 per shard\)$" >/dev/null; then
    pass "rusty logs the 2-shard destination limit"
else
    fail "rusty logs the 2-shard destination limit"
    docker logs rusty 2>&1 | grep -F "RIB shards" || true
fi

# gobgp-b retries every 5 seconds; give it a chance to get in.
sleep 10
if not_established gobgp-b; then
    pass "gobgp-b is not established (rusty does not have it)"
else
    fail "gobgp-b is not established (rusty does not have it)"
fi

echo ""
echo "--- Step 2: add gobgp-b and an export policy ---"
reload step2.toml

if wait_for 60 established gobgp-b; then
    pass "gobgp-b <-> rusty established after reload"
else
    fail "gobgp-b <-> rusty established after reload"
    docker logs rusty 2>&1 | tail -20
fi

if wait_for 30 has_route gobgp-b 10.0.1.0/24 && no_route gobgp-b 10.0.2.0/24; then
    pass "gobgp-b has 10.0.1.0/24 but not 10.0.2.0/24 (new export policy)"
else
    fail "gobgp-b has 10.0.1.0/24 but not 10.0.2.0/24 (new export policy)"
    docker exec gobgp-b gobgp global rib 2>/dev/null || true
fi

if has_route gobgp-a 10.0.2.0/24; then
    pass "gobgp-a still has 10.0.2.0/24 (reload does not run a soft reset)"
else
    fail "gobgp-a still has 10.0.2.0/24 (reload does not run a soft reset)"
fi

docker exec rusty gobgp neighbor "$GOBGP_A" softresetout
if wait_for 30 no_route gobgp-a 10.0.2.0/24 && has_route gobgp-a 10.0.1.0/24; then
    pass "gobgp-a loses 10.0.2.0/24 after soft reset out"
else
    fail "gobgp-a loses 10.0.2.0/24 after soft reset out"
    docker exec gobgp-a gobgp global rib 2>/dev/null || true
fi

echo ""
echo "--- Step 3: delete gobgp-a, change gobgp-b ---"
FLOPS_BEFORE=$(flops gobgp-b)
reload step3.toml

if wait_for 30 not_established gobgp-a; then
    pass "gobgp-a session is down after reload"
else
    fail "gobgp-a session is down after reload"
fi

if docker exec rusty gobgp neighbor 2>/dev/null | grep "$GOBGP_A" >/dev/null; then
    fail "rusty no longer has neighbor gobgp-a"
    docker exec rusty gobgp neighbor 2>/dev/null || true
else
    pass "rusty no longer has neighbor gobgp-a"
fi

# Give a wrongly applied change time to reset the session.
sleep 5
if established gobgp-b && [ "$(flops gobgp-b)" = "$FLOPS_BEFORE" ]; then
    pass "gobgp-b session stays up (changed neighbor is not applied)"
else
    fail "gobgp-b session stays up (changed neighbor is not applied)"
    docker exec gobgp-b gobgp neighbor "$RUSTY" 2>/dev/null || true
fi

if docker logs rusty 2>&1 | grep "neighbor $GOBGP_B is changed" >/dev/null; then
    pass "rusty logs that the change of gobgp-b is not applied"
else
    fail "rusty logs that the change of gobgp-b is not applied"
fi

if rusty_logged "global.config.rib-shards is changed (2 -> 3); it is not applied until restart"; then
    pass "rusty logs that the rib-shards change is not applied"
else
    fail "rusty logs that the rib-shards change is not applied"
fi

if rusty_logged "global is changed"; then
    fail "rusty does not log a generic global change for rib-shards"
else
    pass "rusty does not log a generic global change for rib-shards"
fi

# count_logged <text>: how many lines of rusty's log have <text>.
count_logged() {
    docker logs rusty 2>&1 | grep -cF -- "$1" || true
}

# reloaded_since <n>: rusty has started more than <n> reloads.
reloaded_since() {
    [ "$(count_logged "reloading config file")" -gt "$1" ]
}

echo ""
echo "--- Step 4: a file with rib-shards = 0 is not reloaded at all ---"
# step2 with rib-shards = 0. Applied, it would bring gobgp-a back.
FLOPS_BEFORE=$(flops gobgp-b)
docker exec rusty sh -c \
    "sed 's/rib-shards = 2/rib-shards = 0/' /etc/rustybgp/step2.toml > /tmp/rustybgp.toml && kill -HUP \$(pidof rustybgpd)"

if wait_for 10 rusty_logged "failed to read config file /tmp/rustybgp.toml: invalid configuration: global.config.rib-shards must be in 1..=255, got 0"; then
    pass "rusty refuses to reload a file with rib-shards = 0"
else
    fail "rusty refuses to reload a file with rib-shards = 0"
    docker logs rusty 2>&1 | tail -10
fi

# gobgp-a retries every 5 seconds; give a wrongly applied file time to let
# it in.
sleep 12
if not_established gobgp-a; then
    pass "gobgp-a stays down (nothing of the invalid file is applied)"
else
    fail "gobgp-a stays down (nothing of the invalid file is applied)"
fi

if established gobgp-b && [ "$(flops gobgp-b)" = "$FLOPS_BEFORE" ]; then
    pass "gobgp-b session stays up across the invalid reload"
else
    fail "gobgp-b session stays up across the invalid reload"
fi

echo ""
echo "--- Step 5: rib-shards back to the running value is silent ---"
WARNINGS_BEFORE=$(count_logged "global.config.rib-shards is changed")
RELOADS_BEFORE=$(count_logged "reloading config file")
docker exec rusty sh -c \
    "sed 's/rib-shards = 3/rib-shards = 2/' /etc/rustybgp/step3.toml > /tmp/rustybgp.toml && kill -HUP \$(pidof rustybgpd)"

if wait_for 10 reloaded_since "$RELOADS_BEFORE"; then
    # The warnings are logged right after the "reloading" line.
    sleep 2
    if [ "$(count_logged "global.config.rib-shards is changed")" = "$WARNINGS_BEFORE" ]; then
        pass "rusty does not warn when rib-shards is back to the running value"
    else
        fail "rusty does not warn when rib-shards is back to the running value"
        docker logs rusty 2>&1 | grep -F "rib-shards" || true
    fi
else
    fail "rusty reloads the file with rib-shards back to 2"
fi

if rusty_logged "global is changed"; then
    fail "rusty still logs no generic global change"
else
    pass "rusty still logs no generic global change"
fi

if established gobgp-b && [ "$(flops gobgp-b)" = "$FLOPS_BEFORE" ]; then
    pass "gobgp-b session stays up after the revert"
else
    fail "gobgp-b session stays up after the revert"
fi

echo ""
echo "--- Invalid rib-shards: a second rustybgpd refuses to start ---"

# refuses_to_start <description> <pattern> <command...>: the command, run in
# the rusty container, must exit with an error of its own and print
# <pattern>. It exits before it binds a port, so the running rustybgpd is
# not touched. If it starts, `timeout` kills it (exit 124 or 143) and its
# "RIB shards:" line is in the output; both count as a failure.
refuses_to_start() {
    local what=$1 pattern=$2 out rc=0
    shift 2
    out=$(docker exec rusty "$@" 2>&1) || rc=$?
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ] || [ "$rc" -eq 143 ] \
        || echo "$out" | grep -F "RIB shards:" >/dev/null; then
        fail "$what (it started, exit $rc)"
        echo "$out"
    elif echo "$out" | grep -F -- "$pattern" >/dev/null; then
        pass "$what"
    else
        fail "$what (no '$pattern' in its output)"
        echo "$out"
    fi
}

refuses_to_start "rustybgpd --rib-shards 0 refuses to start" \
    "invalid value '0' for '--rib-shards <N>'" \
    timeout 10 rustybgpd --rib-shards 0

refuses_to_start "rustybgpd --rib-shards 256 refuses to start" \
    "invalid value '256' for '--rib-shards <N>'" \
    timeout 10 rustybgpd --rib-shards 256

docker exec rusty sh -c \
    "sed 's/rib-shards = 2/rib-shards = 256/' /etc/rustybgp/step1.toml > /tmp/bad-rib-shards.toml"
refuses_to_start "rib-shards = 256 in the config file refuses to start" \
    "global.config.rib-shards must be in 1..=255, got 256" \
    timeout 10 rustybgpd -f /tmp/bad-rib-shards.toml

refuses_to_start "a valid --rib-shards does not rescue rib-shards = 256 in the file" \
    "global.config.rib-shards must be in 1..=255, got 256" \
    timeout 10 rustybgpd --rib-shards 8 -f /tmp/bad-rib-shards.toml

docker exec rusty sh -c \
    "sed 's/rib-shards = 2/rib-shards = 0/' /etc/rustybgp/step1.toml > /tmp/zero-rib-shards.toml"
refuses_to_start "rib-shards = 0 in the config file refuses to start" \
    "global.config.rib-shards must be in 1..=255, got 0" \
    timeout 10 rustybgpd -f /tmp/zero-rib-shards.toml

echo ""
echo "--- Shard count precedence: a second rustybgpd logs where N came from ---"

# A config with no neighbors on port 1790, so that a second rustybgpd does
# not touch the running one or its peers.
docker exec rusty sh -c \
    "printf '[global.config]\n  as = 65001\n  router-id = \"172.30.50.1\"\n  port = 1790\n  rib-shards = 2\n' > /tmp/shards-2.toml"
docker exec rusty sh -c \
    "grep -v rib-shards /tmp/shards-2.toml > /tmp/shards-unset.toml"
docker exec rusty sh -c \
    "printf 'global:\n  config:\n    as: 65001\n    router-id: 172.30.50.1\n    port: 1790\n    rib-shards: 4\n' > /tmp/shards-4.yaml"

# starts_with_line <description> <regex> <args...>: rustybgpd <args>, run in
# the rusty container for 5 seconds, logs a line that matches <regex>. The
# output is kept in LAST_OUT for further checks.
LAST_OUT=""
starts_with_line() {
    local what=$1 regex=$2 out
    shift 2
    out=$(docker exec rusty timeout 5 rustybgpd --api-hosts 127.0.0.1:50099 "$@" 2>&1) || true
    LAST_OUT=$out
    if echo "$out" | grep -E -- "$regex" >/dev/null; then
        pass "$what"
    else
        fail "$what"
        echo "$out" | tail -5
    fi
}

starts_with_line "--rib-shards overrides the config key" \
    "RIB shards: 3 \(from --rib-shards, overrides config rib-shards 2\), [0-9]+ cpus; per-family destination limit up to 50331648 \(3 x 16777216 per shard\)$" \
    --rib-shards 3 -f /tmp/shards-2.toml

starts_with_line "--rib-shards 255 without the config key" \
    "RIB shards: 255 \(from --rib-shards\), [0-9]+ cpus; per-family destination limit up to 4278190080 \(255 x 16777216 per shard\)$" \
    --rib-shards 255 -f /tmp/shards-unset.toml

starts_with_line "--rib-shards 1" \
    "RIB shards: 1 \(from --rib-shards, overrides config rib-shards 2\), [0-9]+ cpus; per-family destination limit up to 16777216 \(1 x 16777216 per shard\)$" \
    --rib-shards 1 -f /tmp/shards-2.toml
OUT_FLAG_1=$LAST_OUT

starts_with_line "rib-shards from a YAML config file" \
    "RIB shards: 4 \(from config rib-shards\), [0-9]+ cpus; per-family destination limit up to 67108864 \(4 x 16777216 per shard\)$" \
    -f /tmp/shards-4.yaml

starts_with_line "no flag and no key: one shard per cpu" \
    "RIB shards: ([0-9]+) \(default: one per cpu, at most 255\), \1 cpus; per-family destination limit up to [0-9]+ \(\1 x 16777216 per shard\)$" \
    -f /tmp/shards-unset.toml
OUT_DEFAULT=$LAST_OUT

echo ""
echo "--- An explicit shard count below the default logs one warning ---"

BELOW="is below the default"

# below_default_line <n> <origin> <default>: the exact warning text.
below_default_line() {
    local n=$1 origin=$2 d=$3 per=16777216
    echo "RIB shards: explicit $n from $origin $BELOW $d (one per cpu, at most 255); per-family destination limit lowered to $((n * per)) ($n x $per) from the default $((d * per)) ($d x $per); whole-shard walks (ROUTE-REFRESH, initial dump to a new peer) hold a single lock for 1/$n of the table, which can delay keepalives; recommend rib-shards >= $d for large tables"
}

# The cpu count as the daemon sees it (num_cpus honours cgroup quotas, so
# nproc could differ), from the default run's startup line.
CPUS=$(echo "$OUT_DEFAULT" \
    | sed -n 's/.*RIB shards: [0-9]* (default: one per cpu, at most 255), \([0-9]*\) cpus;.*/\1/p')

if [ "$(echo "$OUT_DEFAULT" | grep -cF -- "$BELOW" || true)" = "0" ]; then
    pass "no flag and no key: no below-the-default warning"
else
    fail "no flag and no key: no below-the-default warning"
    echo "$OUT_DEFAULT" | tail -5
fi

if ! [[ "$CPUS" =~ ^[0-9]+$ ]]; then
    fail "read the cpu count from the default startup line"
elif [ "$CPUS" -lt 2 ]; then
    echo "  SKIP: --rib-shards 1 is not below the default on $CPUS cpu(s)"
else
    DEFAULT_SHARDS=$((CPUS > 255 ? 255 : CPUS))
    WANT=$(below_default_line 1 --rib-shards "$DEFAULT_SHARDS")
    if [ "$(echo "$OUT_FLAG_1" | grep -cF -- "$BELOW" || true)" = "1" ] \
        && echo "$OUT_FLAG_1" | grep -F -- "$WANT" >/dev/null; then
        pass "--rib-shards 1 on $CPUS cpus logs one below-the-default warning"
    else
        fail "--rib-shards 1 on $CPUS cpus logs one below-the-default warning"
        echo "$OUT_FLAG_1" | tail -5
    fi
    # The running rusty has rib-shards = 2 from its config file.
    if [ "$DEFAULT_SHARDS" -gt 2 ]; then
        if rusty_logged "$(below_default_line 2 "config rib-shards" "$DEFAULT_SHARDS")"; then
            pass "rusty warns that config rib-shards = 2 is below the default"
        else
            fail "rusty warns that config rib-shards = 2 is below the default"
            docker logs rusty 2>&1 | grep -F "RIB shards" || true
        fi
    fi
fi

echo ""
echo "--- rusty logs ---"
docker logs rusty 2>&1 | tail -30
echo ""

echo "=== Results: $PASS passed, $FAIL failed ==="

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
