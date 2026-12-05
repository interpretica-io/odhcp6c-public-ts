# Traceability

Finding / requirement → test → fix → TRC, so "what proves this" has an answer.

| Finding / Req | Test (group/iteration) | Verdict text (on failure) | Fix | TRC on master | TRC on fixes |
|---|---|---|---|---|---|
| F-PD-STATUS / REQ-V6C-PD-STATUS | `reply-safety/pd_status` | "odhcp6c installed and re-requested a prefix the server rejected with NoPrefixAvail (RFC 8415 21.13)" | `dut/master-fixes/0001-dhcpv6-do-not-install-a-prefix-the-server-rejected.patch` | FAILED (known) | PASSED |
| F-VLA-SEND / REQ-V6C-NO-UB | `reply-safety/malformed` (all 8 scenarios) | "odhcp6c hit a sanitizer fault on the '\<scenario\>' reply" | `dut/master-fixes/0002-dhcpv6-avoid-a-zero-length-VLA-when-building-IA_NA.patch` | FAILED (known, all scenarios) | PASSED |
| F-IANA-LEAK / REQ-V6C-IANA-EMPTY | `reply-safety/iana_leak` | "odhcp6c shipped uninitialised stack in an empty IA_NA on SOLICIT (CWE-457/200)" | `dut/master-fixes/0002` (same patch ties `ia_na_len` to the entry count) | PASSED (upstream sends empty IA_NA) | PASSED |
| REQ-V6C-LIFECYCLE | `client-lifecycle/lifecycle` | "odhcp6c did not report the offered address/prefix" | — | PASSED | PASSED |
| REQ-V6C-PARSE-SAFE | `reply-safety/malformed` | "odhcp6c crashed on the '\<scenario\>' reply" | — (no parse crash found) | — | — |

## How a finding is closed (the loop)

1. **Name it** — the verdict text above is the finding's name and does not change.
2. **Record it known** — `conf/trc.xml` carries the FAILED row tagged
   `!odhcp6c_fixes`, so a run on master shows a known issue, not a regression.
3. **Fix the code** — the patch in `dut/master-fixes/patches/`. The test does
   not change.
4. **Flip to PASSED** — on `--cfg=localhost-fixes` (tag `odhcp6c_fixes`) the row
   is expected PASSED; if the fix regresses, that run fails.
5. **Tie to the requirement** — the `@par Requirements` ID in each group's
   `package.xml` links the test back to `requirements.md`.
