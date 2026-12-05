# Findings intake

Every known bug and every analysis-surfaced candidate for odhcp6c, with a
reproduce plan, a regression-guard disposition and a CWE. Status is set by a
run, not by reading: a candidate is a bug only once it is reproduced on the
sanitized build.

## Confirmed (reproduced on master-asan, fixed on master-fixes)

| ID | Component | Symptom | CWE | Repro | Status / TRC |
|---|---|---|---|---|---|
| F-PD-STATUS | `dhcpv6.c` `dhcpv6_parse_ia` (IA_PREFIX status branch, ~L1846) | An IA_PREFIX carrying a non-Success Status Code (e.g. NoPrefixAvail) plus a well-formed prefix is still installed in `STATE_IA_PD`: the branch logs the error and sets `*ret=0` but, unlike the symmetric IA_ADDR branch, never clears `update_state`. The client re-requests the rejected prefix in its next IA_PD. A spoofing server can push a prefix of its choosing. RFC 8415 §21.13. | CWE-840 / CWE-345 | `reply-safety/pd_status` (scenario `pd_status_install`): the rogue server rejects its own offered prefix; the test fails if the client re-requests it | open upstream, fixed by `dut/master-fixes/0001`; TRC FAILED on `!odhcp6c_fixes`, PASSED on `odhcp6c_fixes` |
| F-VLA-SEND | `dhcpv6.c` `dhcpv6_send` (`ia_na_array[ia_na_entry_cnt]`, L887) | A zero-length variable-length array is declared whenever the client holds no IA_NA address (every SOLICIT in NA mode). A zero-length VLA is undefined behaviour in ISO C; `-fsanitize=undefined` reports it on every exchange. Benign in practice (the array is unused when the count is 0) but a real UB and a hard stop under a trapping UBSan build. | CWE-758 | `reply-safety/malformed` (any scenario): odhcp6c trips UBSan on the SOLICIT it sends | open upstream, fixed by `dut/master-fixes/0002`; TRC FAILED on `!odhcp6c_fixes` for every scenario, PASSED on `odhcp6c_fixes` |

## Regression caught during the fix (guarded, not shipping)

| ID | Component | Symptom | CWE | Repro | Status / TRC |
|---|---|---|---|---|---|
| F-IANA-LEAK | `dhcpv6.c` `dhcpv6_send` (`ia_na_len`, L903) | The *obvious* fix for F-VLA-SEND — size the VLA `[cnt ? cnt : 1]` and keep `ia_na_len = sizeof(ia_na_array)` — ships a non-empty IA_NA when the client holds no address: 28 bytes of the unwritten array element, i.e. uninitialised stack, on **every SOLICIT**. The empty-IA_NA handling (gated on `ia_na_len == 0`) is skipped. Observed leaking a previously-parsed IA Address (`2001:db8:1::1000`) and a stack pointer (`…24f804d0`) on the wire. A malicious server or any on-link eavesdropper reads it. | CWE-457 / CWE-200 | `reply-safety/iana_leak`: the rogue inspects the client's SOLICIT IA_NA and fails if its body exceeds the 12-byte IA header. Demonstrated empirically: 0 observations on upstream master-asan and on the corrected build, 1 on a deliberately-naive build. | **Not shipping.** Upstream master sends an empty IA_NA (zero-length VLA ⇒ `sizeof` 0); `dut/master-fixes/0002` fixes F-VLA-SEND by tying `ia_na_len` to the entry count, so the leak exists on neither. The test is a permanent regression guard (PASSED on both configs). |

## Areas audited and found clean (arithmetic checked, June-2026 master)

The reply and RA parsers are otherwise well hardened; no memory-corruption bug
reachable from a malicious reply or RA was found. In particular:

- **RFC 6603 Prefix-Exclude parse** (`dhcpv6.c` ~L1849, rewritten in upstream
  `07d324e`): `exclude_length` capped at 64, requires
  `32 <= entry.length < exclude_length <= 64`, the
  `excl_subnet_id + nbytes > sdata + slen` check bounds the read, all shifts
  `< 32`. Sound; and the matching `dhcpv6_send` build path is sound.
- **Authentication / RKAP reconfigure** (`dhcpv6.c` ~L1597, `~L1139`): host-order
  `olen == 28` check, monotonic replay counter, known-SERVERID requirement,
  exactly-one Message option — all correct.
- **RA options** (`ra.c` L594–760): `ND_OPT_ROUTE_INFORMATION`
  `(ri->len-1)*8 <= 16 = sizeof(target)` exact fit; RDNSS and DNSSL bounds land
  on the option boundary (pre-validated by `ra_icmpv6_valid`); captive-portal
  `uri_len` in bounds. `icmpv6_for_each_option` guards `opt->len > 0`.
- **`dhcpv6_log_status_code` VLA** (`dhcpv6.c` ~L2024): `len` is a `uint16_t`
  from an option inside the fixed 1536-byte receive buffer; `buf[len+3]` is
  bounded and never negative. Not a stack-exhaustion vector.
- **`script.c`** `entry_to_env` / `s46_to_env*` / `fqdn_to_env`: buffer sizing
  matches the `snprintf` caps; `dn_expand` is destination-size bounded.

## Observations (not a finding, logged for completeness)

| ID | Component | Note | CWE |
|---|---|---|---|
| O-RA-ENTRY-STALE | `ra.c` `ra_process` | the shared `entry` is not re-zeroed between RA option types, and the 0–3 alignment bytes after a DNSSL name come from the uninitialised `alloca` tail. Not observable: `search_to_env`/ubus read exactly `auxlen` bytes and STATE_RA_SEARCH is never transmitted. Matches upstream. | CWE-457 (informational) |
