# Domain

## What odhcp6c is
The OpenWrt DHCPv6 client. On a CPE it runs on the WAN interface and obtains,
from an upstream DHCPv6 server, an address (IA_NA) and/or a delegated prefix
(IA_PD), plus DNS, NTP, SIP, AFTR, S46 (MAP-E/MAP-T/LW4o6) and captive-portal
information; it also listens for router advertisements. It feeds the acquired
state to netifd — in this suite, to a state script given with `-s` — on each
event (`started`, `bound`, `informed`, `updated`, `rebound`, `ra-updated`,
`stopped`, `unbound`).

## How it is driven
`odhcp6c [options] <interface>`. The suite runs it with `-e` (foreground, log to
stderr), `-l7` (max log), `-P 0` (request any-length PD), `-s <script>` and no
`-d`. Built `-DUBUS=OFF`, it needs no `ubusd` and no `netifd`: it learns its
interface from argv and talks to the kernel via a UDP6 socket (port 546) and a
raw ICMPv6 socket.

## The code under test
| File | Role | Untrusted input |
|---|---|---|
| `dhcpv6.c` | DHCPv6 state machine, option parser, message builder | server ADVERTISE/REPLY/RECONFIGURE and every option |
| `ra.c` | router-advertisement receiver and option parser | on-link ICMPv6 RAs |
| `script.c` | builds the env from learned state, forks the `-s` script | (consumes parsed state) |
| `odhcp6c.c` | main loop, raw socket plumbing, state store | the received datagram length |
| `config.c` | CLI/UCI options | operator input (out of scope) |

## The exchange the suite stages
1. odhcp6c sends RS and SOLICIT (requesting IA_NA and IA_PD).
2. The rogue server answers with ADVERTISE, then REPLY to the client's REQUEST.
3. The reply carries the scenario's option payload (well-formed, malformed, or a
   rejected prefix).
4. odhcp6c parses it, (maybe) binds, and calls the state script; the rogue
   server records what the client sent back.

## Key protocol points the tests lean on
- A client MUST NOT use an IA Address/Prefix carrying a non-Success Status Code
  (RFC 8415 §21.13) — the basis of F-PD-STATUS.
- Option and sub-option lengths are attacker-controlled; the parser must bound
  every read (checked by the malformed battery).
- The client re-sends its stored IAs in later REQUEST/RENEW — which is how an
  installed-but-rejected prefix becomes observable on the wire.
