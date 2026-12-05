# Abuse harness

Reproducible, non-deterministic fuzzing of the real odhcp6c client against a
hostile DHCPv6 server and rogue router, under AddressSanitizer + UBSan. This is
discovery tooling, not a TE group (see `docs/decisions.md` D7); the
deterministic findings it surfaced are encoded as TE tests.

The server side runs in a network namespace (`srv6`) so link-local multicast
crosses the veth. Needs passwordless `sudo` and a built DUT
(`scripts/build-dut.sh master-asan master-fixes`).

| Script | What it does |
|---|---|
| `fuzzsrv.py` | The hostile server/router: answers SOLICIT/REQUEST/RENEW/REBIND/INFO with mutated replies (DNS, S46 MAP-E/MAP-T, status, captive-portal, prefix-exclude) and floods raw malformed RAs (PIO, RIO, RDNSS, DNSSL, MTU). Dumps the client's own IA_NA tail (`LEAK …`) when non-empty. |
| `fuzzrig.sh <secs> [scen]` | One run: netns veth, client under sanitizers on `odh-c`, `fuzzsrv` on `odh-s`. `VARIANT=master-asan\|master-fixes`, `SEED`, `RA_OFF=1`. |
| `campaign.sh <n> <secs>` | Runs `fuzzrig` across `n` seeds, stops at the first sanitizer hit, saves the workdir under `build-dut/hits/`. |
| `leakprobe.sh <variant>` | Captures the client's first SOLICITs and prints the IA_NA option length — empty (12) on upstream/fixed, 40 on a leaking build. |
| `verify_f3.sh` | Builds a deliberately-naive `ia_na_len = sizeof(array)` binary and shows the rogue flags its SOLICIT (F-IANA-LEAK) while upstream and the shipped fix stay silent. |

Example:

```
VARIANT=master-asan ./scripts/abuse/fuzzrig.sh 20 mix   # watch for a sanitizer abort
./scripts/abuse/campaign.sh 60 6                         # seed sweep
./scripts/abuse/verify_f3.sh                             # prove the leak guard bites
```
