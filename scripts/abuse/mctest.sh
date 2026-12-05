#!/bin/bash
# Does ff02::1:2 multicast cross a veth pair within ONE netns?
set -u
sudo ip link del odh-c 2>/dev/null; sleep 0.3
sudo ip link add odh-c type veth peer name odh-s
sudo sysctl -q -w net.ipv6.conf.odh-c.accept_dad=0 net.ipv6.conf.odh-s.accept_dad=0
sudo sysctl -q -w net.ipv6.conf.all.forwarding=0
sudo ip link set odh-c up; sudo ip link set odh-s up
sudo ip -6 addr add fe80::2/64 dev odh-c nodad
sudo ip -6 addr add fe80::1/64 dev odh-s nodad
sleep 1
WD=$(mktemp -d); chmod 777 "$WD"
# receiver joined on odh-s
cat > "$WD/rx.py" <<'PY'
import socket,struct,sys
idx=socket.if_nametoindex("odh-s")
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("::",547,0,idx))
mreq=socket.inet_pton(socket.AF_INET6,"ff02::1:2")+struct.pack("I",idx)
s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_JOIN_GROUP,mreq)
s.settimeout(4)
try:
    d,f=s.recvfrom(2048); print("RX GOT len=%d from=%s"%(len(d),f[0]))
except socket.timeout: print("RX TIMEOUT (no multicast delivered)")
PY
sudo python3 "$WD/rx.py" & RXPID=$!
sleep 1
sudo timeout 6 tcpdump -nni odh-s 'udp port 547' -c 3 > "$WD/s.td" 2>&1 &
sudo timeout 6 tcpdump -nni odh-c 'udp port 547' -c 3 > "$WD/c.td" 2>&1 &
sleep 0.5
# sender on odh-c
cat > "$WD/tx.py" <<'PY'
import socket,struct
idx=socket.if_nametoindex("odh-c")
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("fe80::2",546,0,idx))
s.sendto(b"\x01ABC"+b"\x00"*20,("ff02::1:2",547,0,idx)); print("TX sent")
PY
sudo python3 "$WD/tx.py"
wait $RXPID
echo "### tcpdump odh-c (egress) ###"; grep -c "IP6" "$WD/c.td" 2>/dev/null; cat "$WD/c.td" | grep IP6 | head -2
echo "### tcpdump odh-s (ingress) ###"; grep -c "IP6" "$WD/s.td" 2>/dev/null; cat "$WD/s.td" | grep IP6 | head -2
sudo ip link del odh-c 2>/dev/null; echo done