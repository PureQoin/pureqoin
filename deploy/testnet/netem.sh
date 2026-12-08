#!/usr/bin/env bash
# BENCHMARK ONLY: emulate wide-area latency between validators with the Linux
# kernel (tc netem). Only peer-to-peer traffic (TCP port 26600, both
# directions) is delayed, by rtt/2 on each host's egress, so the round trip
# between two hosts that both run this is <rtt>. SSH and the API are untouched.
#   sudo bash netem.sh <rtt_ms> [loss_pct]     e.g. 150, or 20 1
#   sudo bash netem.sh 0                        remove
. "$(dirname "$0")/lib.sh"
need_root
RTT=${1:?rtt_ms}; LOSS=${2:-0}
DEV=$(ip route show default | awk '{print $5; exit}')
tc qdisc del dev "$DEV" root 2>/dev/null || true
if [ "$RTT" = 0 ] && [ "$LOSS" = 0 ]; then echo "netem off on $DEV"; exit 0; fi
modprobe sch_netem 2>/dev/null || { apt-get -qq install -y "linux-modules-extra-$(uname -r)" >/dev/null && modprobe sch_netem; }
ONE=$(( RTT / 2 ))
tc qdisc add dev "$DEV" root handle 1: prio bands 3
NETEM=(delay "${ONE}ms")
[ "$LOSS" != 0 ] && NETEM+=(loss "${LOSS}%")
tc qdisc add dev "$DEV" parent 1:3 handle 30: netem "${NETEM[@]}" limit 100000
tc filter add dev "$DEV" parent 1:0 protocol ip prio 1 u32 match ip dport "$P2P_PORT" 0xffff flowid 1:3
tc filter add dev "$DEV" parent 1:0 protocol ip prio 1 u32 match ip sport "$P2P_PORT" 0xffff flowid 1:3
echo "netem on $DEV: ${ONE} ms each way on port $P2P_PORT (rtt ${RTT} ms), loss ${LOSS}%"
