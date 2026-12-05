# PR: dhcpv6: do not install a prefix the server rejected

Branch: `fix/dhcpv6-pd-status-reject` -> base `openwrt/odhcp6c:master`

`dhcpv6_parse_ia()` stores an IA Prefix even when its Status Code is an error
(e.g. NoPrefixAvail). Unlike the IA Address path, it does not clear
`update_state`, so the rejected prefix lands in `STATE_IA_PD` and the client
re-requests it in its next IA_PD. A spoofing server can use this to push a
prefix of its choosing (RFC 8415 §21.13: the client must not use it).

Fix: clear `update_state` on an IA_PREFIX error status, matching the IA_ADDR
path one branch above. One line.
