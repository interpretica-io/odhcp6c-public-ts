#!/bin/bash
# Verify the F3 (IA_NA stack-leak) test equipment: the rogue must flag a
# non-empty SOLICIT IA_NA on a leaking binary and stay silent on correct ones.
set -u
TSD="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/../.." && pwd)"
B=$TSD/build-dut
TS=$TSD
ROGUE="$B/rogue-dhcpv6"
NS=srv6

# 1) rebuild the rogue (picks up the new IA_NA inspection)
cc -O2 -g -Wall -o "$ROGUE" "$TS/serve/rogue_dhcpv6.c" || { echo "rogue build FAIL"; exit 1; }
echo "rogue rebuilt"

# 2) build a leaking "badfix" odhcp6c: revert ia_na_len to sizeof(array)
FX=$B/src-master-fixes
cp "$FX/src/dhcpv6.c" /tmp/dhcpv6.c.good
sed -i 's/ia_na_len = ia_na_entry_cnt \* sizeof(ia_na_array\[0\]);/ia_na_len = sizeof(ia_na_array);/' "$FX/src/dhcpv6.c"
if ! grep -q "ia_na_len = sizeof(ia_na_array);" "$FX/src/dhcpv6.c"; then echo "sed-badfix FAIL"; cp /tmp/dhcpv6.c.good "$FX/src/dhcpv6.c"; exit 1; fi
( cd "$FX/_build" && cmake --build . --target odhcp6c -j4 >/tmp/badfix.build 2>&1 ) || { echo "badfix build FAIL"; tail -5 /tmp/badfix.build; cp /tmp/dhcpv6.c.good "$FX/src/dhcpv6.c"; exit 1; }
cp "$FX/_build/odhcp6c" /tmp/odhcp6c-badfix
echo "badfix built -> /tmp/odhcp6c-badfix"
# restore and rebuild the correct master-fixes
cp /tmp/dhcpv6.c.good "$FX/src/dhcpv6.c"
( cd "$FX/_build" && cmake --build . --target odhcp6c -j4 >/tmp/refix.build 2>&1 ) && cp "$FX/_build/odhcp6c" "$B/dut-prefix/master-fixes/sbin/odhcp6c" && echo "master-fixes restored"

run_one() {
  local name="$1" bin="$2" lib="$3"
  sudo pkill -f rogue-dhcpv6 2>/dev/null; sudo pkill -f odhcp6c 2>/dev/null
  sudo ip netns del $NS 2>/dev/null; sudo ip link del odh-c 2>/dev/null; sleep 0.3
  sudo ip netns add $NS
  sudo ip link add odh-c type veth peer name odh-s
  sudo ip link set odh-s netns $NS
  sudo sysctl -q -w net.ipv6.conf.odh-c.accept_dad=0
  sudo ip netns exec $NS sysctl -q -w net.ipv6.conf.odh-s.accept_dad=0
  sudo ip link set odh-c up; sudo ip -6 addr add fe80::2/64 dev odh-c nodad
  sudo ip netns exec $NS ip link set lo up
  sudo ip netns exec $NS ip link set odh-s up
  sudo ip netns exec $NS ip -6 addr add fe80::1/64 dev odh-s nodad
  sleep 1
  local WD; WD=$(mktemp -d); chmod 777 "$WD"
  sudo ip netns exec $NS env LD_LIBRARY_PATH="$lib" "$ROGUE" odh-s valid > "$WD/rogue.log" 2>&1 &
  sleep 0.5
  sudo sh -c "ASAN_OPTIONS=halt_on_error=0 LD_LIBRARY_PATH=$lib timeout 6 $bin -e -l3 -N try -P 56 odh-c >$WD/o.out 2>$WD/o.err &"
  sleep 7
  local obs; obs=$(grep -c "observed=iana-solicit-nonempty" "$WD/rogue.log")
  local ex; ex=$(grep -m1 "observed=iana-solicit-nonempty" "$WD/rogue.log")
  echo ">>> $name : iana-leak-observations=$obs   $ex"
  sudo pkill -f rogue-dhcpv6 2>/dev/null; sudo pkill -f odhcp6c 2>/dev/null
  sudo ip netns del $NS 2>/dev/null; sudo ip link del odh-c 2>/dev/null
}

LIB="$B/dut-prefix/master-fixes/lib:$B/deps/lib"
echo "=== upstream (master-asan) — expect 0 ==="
run_one upstream-asan "$B/dut-prefix/master-asan/sbin/odhcp6c" "$B/dut-prefix/master-asan/lib:$B/deps/lib"
echo "=== corrected (master-fixes) — expect 0 ==="
run_one corrected "$B/dut-prefix/master-fixes/sbin/odhcp6c" "$LIB"
echo "=== BADFIX (naive sizeof) — expect >=1 ==="
run_one badfix /tmp/odhcp6c-badfix "$LIB"
