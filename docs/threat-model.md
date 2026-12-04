# Threat model

## Asset
odhcp6c, the OpenWrt DHCPv6(-PD)/RA client, running as root on the WAN side of a
CPE. It configures the device's addresses, prefixes, routes, DNS and S46 state
from what a DHCPv6 server and on-link routers tell it, and hands that state to a
root state script (or ubus).

## Attacker
An unauthenticated on-link peer: a rogue or spoofing **DHCPv6 server** (UDP 547,
`ff02::1:2`) or a **rogue router** (ICMPv6 RA). DHCPv6 has no server
authentication by default, so any host on the link can answer the client's
solicitation. The attacker's only capability needed is to send a reply the
client will parse.

## Entry points (untrusted input)
- **DHCPv6 server replies** — `dhcpv6.c`: ADVERTISE/REPLY/RECONFIGURE and every
  option (IA_NA/IA_ADDR, IA_PD/IA_PREFIX + Prefix-Exclude, status codes, DNS,
  DNS-search, NTP/SNTP/SIP, AFTR, S46 MAP-E/MAP-T/LW, captive portal, auth).
- **Router advertisements** — `ra.c`: PIO, RIO, RDNSS, DNSSL, MTU, captive
  portal.
- **The state passed to the script** — `script.c`: env variables built from the
  above and consumed by a root shell script.

## Threats
1. **Memory corruption in a parser** → crash (DoS of connectivity) or, worse, an
   overwrite. The option iterators are bounds-checked and the audit found no
   reachable corruption on current master; the suite keeps that covered with a
   malformed-reply battery under ASan.
2. **Undefined behaviour** → a trapping sanitizer build aborts the client on a
   normal exchange. **F-VLA-SEND** is this: a zero-length VLA on every SOLICIT.
3. **Protocol-conduct violation / spoofing** → the client acts on data it should
   have rejected. **F-PD-STATUS** is this: a prefix the server marked
   NoPrefixAvail is installed and re-requested, letting a spoofing server push a
   prefix of its choosing (RFC 8415 §21.13).
4. **Resource growth / leak of uninitialised memory** to the script or the wire.

## Out of scope
The CLI/UCI configuration path (`config.c`) — operator-supplied, not network
input; and ubus event mode (`-DUBUS=OFF` in the suite).

## Trust boundary
The link between `odh-c` (client, DUT) and `odh-s` (attacker). Every verdict for
a crash, a sanitizer fault or a protocol violation comes from a reply that
crossed that boundary.
