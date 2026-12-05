# odhcp6c-ts

Security test suite for **odhcp6c**, the OpenWrt DHCPv6(-PD) and
router-advertisement client. It runs the real odhcp6c against a hostile DHCPv6
server over an isolated veth link, under AddressSanitizer and
UndefinedBehaviorSanitizer, and checks that the client parses untrusted replies
safely and follows the protocol. Built on the Interpretica Test Environment (TE).

odhcp6c is the client, so the roles are inverted: odhcp6c runs on one side of the
link (`odh-c`) and the attacker is the server it talks to, `rogue_dhcpv6` on the
other side (`odh-s`, in its own network namespace). Each test checks three things:
odhcp6c stays alive, its stderr is sanitizer-clean, and the rogue server reports
whether the client behaved.

## Tests

- **client-lifecycle/lifecycle**: odhcp6c acquires an address and a prefix from a
  well-formed server and reports both to its state script.
- **reply-safety/pd_status**: odhcp6c must not store or re-request an IA Prefix
  the server rejected with a Status Code (RFC 8415 21.22).
- **reply-safety/iana_leak**: a SOLICIT with no stored address must carry an empty
  IA_NA, not uninitialised stack bytes (CWE-457/200).
- **reply-safety/malformed**: a battery of malformed and adversarial replies
  (truncated options, bad lengths, bogus status codes, S46 MAP-E/MAP-T, DNS).
  odhcp6c must not crash or trip a sanitizer.

## Run

The suite needs the TE framework as a sibling checkout and passwordless `sudo` on
the agent (veth, netns, binding UDP 547):

    git clone https://github.com/interpretica-io/test-environment ../test-environment
    ./scripts/run.sh guess --cfg=localhost          # against upstream odhcp6c
    ./scripts/run.sh guess --cfg=localhost-fixes    # against the patched build

On `localhost` the known findings are expected failures, tracked in `conf/trc.xml`;
on `localhost-fixes` (upstream + `dut/master-fixes/patches`) every test passes. Read
results with `cat log.txt` or `./scripts/html-log.sh`.

## Layout

    serve/rogue_dhcpv6.c   the hostile DHCPv6 server the tests drive odhcp6c with
    odhcp6c-ts/            the TE package: test groups and the tsapi helper library
    dut/master-fixes/      the fix patches the suite verifies
    scripts/build-dut.sh   builds odhcp6c (+ deps) and the rogue server
    conf/                  TE engine configuration
