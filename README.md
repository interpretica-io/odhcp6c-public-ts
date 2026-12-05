# odhcp6c-ts: odhcp6c DHCPv6/RA client security test suite

Target: **odhcp6c**, the OpenWrt DHCPv6(-PD) and router-advertisement *client*
(`git.openwrt.org/project/odhcp6c.git`). odhcp6c runs as root on the WAN side of
most OpenWrt routers and parses whatever a DHCPv6 server or an on-link router
sends it. The attacker here is a hostile or spoofing server: it needs only to
answer the client's solicitation.

The suite runs the **real** odhcp6c against a **hostile DHCPv6 server** over an
isolated veth pair in a network namespace, under AddressSanitizer and
UndefinedBehaviorSanitizer, and checks that the client parses untrusted replies
safely and obeys the protocol.

## Layout

```
scripts/build-dut.sh     build odhcp6c (+ deps) and the rogue server
serve/rogue_dhcpv6.c     test equipment: the hostile DHCPv6 server
dut/master-fixes/        the two fix patches the suite guards
odhcp6c-ts/              the TE package
  lib/tsapi_odhcp6c.*    run odhcp6c on odh-c and the rogue server on odh-s
  lib/tsapi_agent,trace,evo   generic agent/trace/chart helpers
  client-lifecycle/      functional: acquire an address and a prefix
  reply-safety/          security: pd_status (F1) and malformed (F2 + battery)
conf/                    TE engine configuration (localhost)
docs/                    threat model, requirements, findings, decisions
```

## The polarity: client DUT, server attacker

odhcp6c is a client, so the harness inverts the usual roles:

- **odhcp6c (DUT)** runs on `odh-c`. It is built with `-DUBUS=OFF` (the client
  learns its interface from argv and talks to the kernel directly — it needs
  neither `ubusd` nor `netifd`), run in the foreground (`-e`), requesting a PD
  (`-P 0`) and an address, with a state script (`-s`) that records what it
  learned.
- **`rogue_dhcpv6` (attacker)** runs on `odh-s`. It binds `[::]:547`, joins
  `ff02::1:2`, answers the client's SOLICIT with an ADVERTISE and its REQUEST
  with a REPLY, and injects the malformed or adversarial option the scenario is
  about. It prints one machine-readable observation line per event, which the
  tests parse (see `docs/decisions.md`). It is test equipment only: it runs on
  the suite's private veth and serves only the client under test.

Observation is threefold: the odhcp6c process stays alive, its captured stderr
is sanitizer-clean, and the rogue server reports whether the client behaved.

## DUT build

`scripts/build-dut.sh master-asan` builds, into `build-dut/dut-prefix/`, the
dependency chain (json-c 0.18, libubox `49056d17`) and odhcp6c at the pinned
master commit `10a52220` (2026-06-27) with
`-fsanitize=address,undefined`. `master-fixes` is the same with
`dut/master-fixes/patches/` applied; `master` is an unsanitized hardened build.
The rogue server (`serve/rogue_dhcpv6.c`, plain C) is built alongside. A
`PROVENANCE` file records the refs and flags. The build is reproducible from the
pins.

## Findings this suite guards

Both are real bugs in odhcp6c master, confirmed present on `master-asan` and
absent on `master-fixes`, and reproduced end-to-end by the suite:

- **F-PD-STATUS** (`reply-safety/pd_status`): `dhcpv6_parse_ia()` installs an
  IA_PREFIX that the server rejected with a Status Code (e.g. NoPrefixAvail),
  because — unlike the symmetric IA_ADDR path — it does not clear
  `update_state`. The client then re-requests, in its own IA_PD, a prefix the
  server refused. RFC 8415 §21.13 violation; a spoofing server can push a prefix
  of its choosing. Fixed by `dut/master-fixes/0001`.
- **F-VLA-SEND** (`reply-safety/malformed`): `dhcpv6_send()` declares a
  zero-length VLA (`ia_na_array[ia_na_entry_cnt]`) on every SOLICIT with no
  stored address — undefined behaviour reported by UBSan on every exchange.
  Fixed by `dut/master-fixes/0002`.

And one regression the suite guards against — a stack-disclosure the *obvious*
fix for F-VLA-SEND would introduce:

- **F-IANA-LEAK** (`reply-safety/iana_leak`): sizing the VLA `[cnt ? cnt : 1]`
  but leaving `ia_na_len = sizeof(ia_na_array)` makes every SOLICIT carry a
  28-byte IA Address of **uninitialised stack** (observed leaking a prior
  IA Address and a stack pointer on the wire — CWE-457/200). Upstream's
  zero-length VLA sends an empty IA_NA, so the leak is on neither upstream nor
  the shipped fix (`0002` ties `ia_na_len` to the entry count); the test is a
  permanent guard. Found with the abuse harness below.

See `docs/findings-intake.md`.

## Abuse harness (how F-IANA-LEAK was found)

`scripts/abuse/` drives the real client against a hostile server/router that
floods mutated DHCPv6 replies (DNS, S46 MAP-E/MAP-T, status, captive-portal,
prefix-exclude) **and** raw malformed Router Advertisements (PIO, RIO, RDNSS,
DNSSL, MTU) under ASan+UBSan, across many seeds, watching the client's stderr
for a sanitizer abort and its own emitted options for leaked stack:

```
scripts/abuse/campaign.sh 60 6          # 60 seeds x 6s on master-fixes
VARIANT=master-asan scripts/abuse/fuzzrig.sh 20 mix
```

The RA and reply parsers survived the battery with no sanitizer fault (the
audit in `docs/findings-intake.md` explains the bounds that hold); the one
defect the harness surfaced was F-IANA-LEAK.

## Run

The suite needs the Test Environment framework as a sibling checkout:

```
git clone https://github.com/interpretica-io/test-environment ../test-environment
```

Run it (Docker build image carries every TE dependency):

```
./scripts/run.sh docker guess --cfg=localhost            # against master (ASan): known fails
./scripts/run.sh docker guess --cfg=localhost-fixes      # against master+fixes: all pass
```

The suite needs passwordless `sudo` on the agent (veth, sysctl, binding UDP 547,
a raw ICMPv6 socket). Read results with `cat log.txt` or `./scripts/html-log.sh`.
On `localhost` the known-bad iterations (F-PD-STATUS, every F-VLA-SEND scenario)
are expected FAILs tracked in `conf/trc.xml`; on `localhost-fixes` they pass.

## Quick standalone reproduction (no TE)

`serve/rogue_dhcpv6.c` and a two-namespace veth are all the bugs need. The
suite's `tsapi_odhcp6c` encodes the same bring-up; the bug shows as the rogue
server logging `observed=rejected-prefix-rerequested` (F-PD-STATUS) and odhcp6c
printing a `dhcpv6.c:887 ... variable length array bound ... 0` UBSan line
(F-VLA-SEND) on `master-asan`, both absent on `master-fixes`.
