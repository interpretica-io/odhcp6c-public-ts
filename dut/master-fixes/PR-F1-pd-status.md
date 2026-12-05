# PR: dhcpv6: do not store a prefix the server rejected

Branch: `fix/dhcpv6-pd-status-reject` -> base `openwrt/odhcp6c:master`

RFC 8415 §21.22: a Status Code sub-option reports the status of operations
involving the enclosing IA Prefix option. When that status is not Success,
`dhcpv6_parse_ia()` logs the error but leaves `update_state` true. Unlike the
IA Address path, it therefore still passes the prefix to
`odhcp6c_update_entry()`, so a prefix carrying an error status is added to or
updated in `STATE_IA_PD` and included in subsequent IA_PD requests.

Fix: clear `update_state` on an IA_PREFIX error status, matching the IA_ADDR
path. One line. (Wording agreed with codex over ansa.)
