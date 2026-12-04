# master-fixes

Fixes found while testing odhcp6c master, applied on top of it in the
`master-fixes` runs. One `.patch` per commit, from
`git format-patch master..<branch> --no-signature`; refresh with the same
command.

| Patch | Bug |
|---|---|
| 0001-dhcpv6-do-not-install-a-prefix-the-server-rejected | `dhcpv6_parse_ia()` installs an IA_PREFIX that carries an error Status Code (e.g. NoPrefixAvail): unlike the symmetric IA_ADDR branch it never clears `update_state`, so the client stores and re-requests, in its own IA_PD, a prefix the server refused. A spoofing server can push a prefix of its choosing. RFC 8415 §21.13. Reproducer: `reply-safety/pd_status` (finding F-PD-STATUS). |
| 0002-dhcpv6-avoid-a-zero-length-VLA-when-building-IA_NA | `dhcpv6_send()` declares `ia_na_array[ia_na_entry_cnt]` when the client holds no IA_NA address (every SOLICIT in NA mode): a zero-length VLA, undefined behaviour in ISO C, reported by `-fsanitize=undefined` on every exchange. Reproducer: `reply-safety/malformed` (finding F-VLA-SEND). |
