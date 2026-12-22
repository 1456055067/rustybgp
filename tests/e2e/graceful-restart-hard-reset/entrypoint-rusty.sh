#!/bin/bash
set -e

rustybgpd -f /etc/rustybgp.yaml &
BGPD_PID=$!

MAX_ATTEMPTS=30
for i in $(seq 1 $MAX_ATTEMPTS); do
    if gobgp global 2>/dev/null; then
        echo "rustybgpd gRPC API is ready"
        break
    fi
    if [ "$i" -eq "$MAX_ATTEMPTS" ]; then
        echo "rustybgpd gRPC API not ready after $MAX_ATTEMPTS attempts"
        exit 1
    fi
    sleep 1
done

# The route FRR must flush when rustybgp sends a Hard Reset.
gobgp global rib add 10.100.0.0/24 nexthop 172.30.52.1

wait $BGPD_PID
