# PR: dhcpv6: avoid a zero-length VLA when building IA_NA

Branch: `fix/dhcpv6-iana-zero-vla` -> base `openwrt/odhcp6c:master`

`dhcpv6_send()` declares `ia_na_array[ia_na_entry_cnt]`. On a SOLICIT with no
stored address `ia_na_entry_cnt` is 0 — a zero-length VLA, undefined behaviour
in ISO C, flagged by UBSan on every such send.

Fix: size the array to `[ia_na_entry_cnt ? ia_na_entry_cnt : 1]` and set
`ia_na_len = ia_na_entry_cnt * sizeof(ia_na_array[0])` (not
`sizeof(ia_na_array)`, which after the resize would ship one unwritten
element — 28 bytes of uninitialised stack — in an otherwise-empty IA_NA). An
empty IA_NA stays empty.
