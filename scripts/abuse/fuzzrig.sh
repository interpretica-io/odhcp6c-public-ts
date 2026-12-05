#!/bin/bash
# odhcp6c on-wire abuse rig (netns-isolated server side so multicast crosses).
# Client odhcp6c runs in the root netns on odh-c; the hostile server/router
# runs in netns "srv6" on odh-s and floods malformed DHCPv6 replies + RAs.
# Watches the client's stderr for an AddressSanitizer/UBSan abort.
#
# Env: VARIANT (master-asan|master-fixes), SEED, RA_OFF, RA_PER_LOOP, SCEN
# Usage: fuzzrig.sh <seconds> [scenario]
set -u
TSD="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/../.." && pwd)"
SECS="${1:-20}"
SCEN="${2:-mix}"
NS=srv6
B=$TSD/build-dut
VARIANT="${VARIANT:-master-fixes}"
ODH="$B/dut-prefix/$VARIANT/sbin/odhcp6c"
LIB="$B/dut-prefix/$VARIANT/lib:$B/deps/lib"
WD=$(mktemp -d); chmod 777 "$WD"
echo "workdir=$WD scenario=$SCEN secs=$SECS variant=$VARIANT seed=${SEED:-0}"

cleanup() {
  sudo pkill -f "sbin/odhcp6c" 2>/dev/null
  sudo ip netns pids $NS 2>/dev/null | xargs -r sudo kill 2>/dev/null
  sudo ip netns del $NS 2>/dev/null
  sudo ip link del odh-c 2>/dev/null
}
trap cleanup EXIT
cleanup; sleep 0.3

sudo ip netns add $NS
sudo ip link add odh-c type veth peer name odh-s
sudo ip link set odh-s netns $NS
sudo sysctl -q -w net.ipv6.conf.odh-c.accept_dad=0 net.ipv6.conf.odh-c.accept_ra=0 2>/dev/null
sudo ip netns exec $NS sysctl -q -w net.ipv6.conf.odh-s.accept_dad=0 net.ipv6.conf.odh-s.forwarding=1 2>/dev/null
sudo ip link set odh-c up
sudo ip -6 addr add fe80::2/64 dev odh-c nodad
sudo ip netns exec $NS ip link set lo up
sudo ip netns exec $NS ip link set odh-s up
sudo ip netns exec $NS ip -6 addr add fe80::1/64 dev odh-s nodad
sudo ip netns exec $NS ip -6 addr add 2001:db8:1::1/64 dev odh-s nodad
sleep 1

cat > "$WD/script.sh" <<SH
#!/bin/sh
echo "SCRIPT ev=\$2 ADDR=\$ADDRESSES PFX=\$PREFIXES RDNSS=\$RDNSS DOMAINS=\$DOMAINS AFTR=\$AFTR SNTP=\$SNTP_IP MAPE=\$MAPE MAPT=\$MAPT" >> "$WD/script.log"
SH
chmod +x "$WD/script.sh"

# hostile server/router inside the netns
sudo ip netns exec $NS env WD="$WD" SCEN="$SCEN" SEED="${SEED:-0}" \
     RA_OFF="${RA_OFF:-0}" RA_PER_LOOP="${RA_PER_LOOP:-5}" \
     python3 $TSD/scripts/abuse/fuzzsrv.py odh-s > "$WD/srv.log" 2>&1 &
sleep 1

# odhcp6c (client) in root netns, under sanitizers, requesting addr+PD
sudo sh -c "ASAN_OPTIONS=abort_on_error=0:halt_on_error=0:detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0 LD_LIBRARY_PATH=$LIB timeout $SECS $ODH -e -l7 -P 56 -s $WD/script.sh odh-c > $WD/odh.out 2> $WD/odh.err &"
sleep "$SECS"; sleep 1

echo "===== SANITIZER HITS ====="
grep -aiE "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error|SUMMARY:|heap-buffer|stack-buffer|global-buffer|SEGV|null pointer|out of bounds|use-after|__asan|__ubsan" "$WD/odh.err" | head -40
echo "===== odh.err tail ====="; tail -20 "$WD/odh.err"
echo "===== events (uniq tail) ====="; sort "$WD/script.log" 2>/dev/null | uniq -c | sort -rn | head -12
echo "===== bound? ====="; grep -aE "ev=bound|ADDR=2001|PFX=2001" "$WD/script.log" 2>/dev/null | head -3
echo "===== srv.log tail ====="; tail -8 "$WD/srv.log"
echo "WD=$WD VARIANT=$VARIANT SEED=${SEED:-0}"
