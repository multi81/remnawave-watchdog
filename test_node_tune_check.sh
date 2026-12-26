#!/usr/bin/env bash
# Offline. Only run the part before the first installation command.
set -eu
cd "$(dirname "$0")"
grep -q '^B=/root/node-tune-backup/' node_tune.sh
prefix=$(sed '/^B=\/root\/node-tune-backup\//,$d' node_tune.sh)
id() { echo 0; }
ip() { [ "$QUEUE" = no_route ] && return 1; echo "default via 192.0.2.1 dev eth0"; }
tc() { [ "$QUEUE" = missing ] && return 1; echo "qdisc $QUEUE 0: root"; }
sysctl() {
  [ "$1" = -n ] || exit 99
  case "$2" in
    net.ipv4.tcp_congestion_control) echo "$CC" ;;
    net.netfilter.nf_conntrack_max) echo "$LIMIT" ;;
    net.mptcp.enabled) echo "$MP" ;;
    *) echo 0 ;;
  esac
}
ss() { [ "$DOCKER" != bad_ss ]; }
docker() { [ "$DOCKER" != timeout ]; }
nsenter() { return 1; }
timeout() { shift; "$@"; }
export -f id ip tc sysctl ss docker nsenter timeout
check() {
  export LIMIT=$1 QUEUE=$2 MP=$3 DOCKER=$4 CC=${6:-bbr}
  rc=0
  result=$(bash -c "$prefix
exit 99" bash --check 2>&1) || rc=$?
  if [ "$rc" != "$5" ]; then echo "FAIL $* got $rc $result"; exit 1; fi
}
check 100000 fq 0 ok 0
check 80000 fq 0 ok 4
check 0 fq 0 ok 4
check 100000 cake 0 ok 0
check 100000 missing 0 ok 5
check 100000 fq 0 timeout 5
check 100000 fq 1 ok 4
check 100000 fq 0 bad_ss 5
check 262144 fq 0 ok 4 cubic
check '' fq 0 ok 5
check 80000 fq 0 timeout 4
check 100000 no_route 0 ok 5
echo "OK 12"
