#!/bin/bash
# Prove the IA_NA uninitialized-stack disclosure: run odhcp6c (a given variant),
# passively capture its first few SOLICITs on odh-s, and dump the IA_NA option
# body (option 3) as hex. Upstream sends an empty IA_NA (body 12 B); the buggy
# fix appends a 28-byte IA Address of uninitialized stack.
set -u
TSD="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/../.." && pwd)"
VARIANT="${1:-master-fixes}"
NS=srv6
B=$TSD/build-dut
ODH="$B/dut-prefix/$VARIANT/sbin/odhcp6c"
LIB="$B/dut-prefix/$VARIANT/lib:$B/deps/lib"
sudo pkill -f sbin/odhcp6c 2>/dev/null; sudo ip netns pids $NS 2>/dev/null | xargs -r sudo kill 2>/dev/null
sudo ip netns del $NS 2>/dev/null; sudo ip link del odh-c 2>/dev/null; sleep 0.3
sudo ip netns add $NS
sudo ip link add odh-c type veth peer name odh-s
sudo ip link set odh-s netns $NS
sudo sysctl -q -w net.ipv6.conf.odh-c.accept_dad=0
sudo ip netns exec $NS sysctl -q -w net.ipv6.conf.odh-s.accept_dad=0
sudo ip link set odh-c up
sudo ip -6 addr add fe80::2/64 dev odh-c nodad
sudo ip netns exec $NS ip link set lo up
sudo ip netns exec $NS ip link set odh-s up
sudo ip netns exec $NS ip -6 addr add fe80::1/64 dev odh-s nodad
sleep 1
WD=$(mktemp -d); chmod 777 "$WD"
cat > "$WD/listen.py" <<'PY'
import socket,struct,sys
idx=socket.if_nametoindex("odh-s")
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("::",547,0,idx))
mreq=socket.inet_pton(socket.AF_INET6,"ff02::1:2")+struct.pack("I",idx)
s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_JOIN_GROUP,mreq)
s.settimeout(8)
seen=0
while seen<3:
    try: d,f=s.recvfrom(4096)
    except socket.timeout: break
    if not d or d[0]!=1: continue  # SOLICIT only
    seen+=1
    i=4
    while i+4<=len(d):
        c,l=struct.unpack("!HH",d[i:i+4]); v=d[i+4:i+4+l]
        if c==3:  # IA_NA
            body=v[12:]  # after iaid(4)+t1(4)+t2(4)
            print("SOLICIT#%d IA_NA optlen=%d body_after_hdr12=%d hex=%s"%(seen,l,len(body),body.hex()))
        i+=4+l
PY
sudo ip netns exec $NS python3 "$WD/listen.py" > "$WD/ia.log" 2>&1 &
sleep 0.5
# run odhcp6c requesting a NA address (stateful) but server never replies -> repeated SOLICITs with empty STATE_IA_NA
sudo sh -c "LD_LIBRARY_PATH=$LIB timeout 7 $ODH -e -l5 -N try -P 56 odh-c > $WD/odh.out 2>$WD/odh.err &"
sleep 8
echo "=== VARIANT=$VARIANT ==="
cat "$WD/ia.log"
sudo pkill -f sbin/odhcp6c 2>/dev/null; sudo ip netns del $NS 2>/dev/null; sudo ip link del odh-c 2>/dev/null
echo "WD=$WD"
