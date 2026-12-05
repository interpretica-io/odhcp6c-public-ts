# Requirements

Each row is a testable statement about odhcp6c's behaviour when it parses and
acts on untrusted server/router input. Source is the RFC clause or the threat it
addresses. `Test` names the group/iteration that exercises it.

| ID | Requirement | Source | Test | Status |
|---|---|---|---|---|
| REQ-V6C-LIFECYCLE | From a well-formed server the client solicits, requests, binds, and reports the acquired IA_NA address and IA_PD prefix to its state script | RFC 8415 §18.2 | `client-lifecycle/lifecycle` | covered |
| REQ-V6C-PD-STATUS | The client MUST NOT use (install or re-request) an IA Prefix whose IAprefix-options carry a Status Code other than Success | RFC 8415 §21.13, §21.22 | `reply-safety/pd_status` | **F-PD-STATUS** — fails on master, passes on fixes |
| REQ-V6C-ADDR-STATUS | The client MUST NOT use an IA Address whose IAaddr-options carry a non-Success Status Code | RFC 8415 §21.13, §21.6 | (covered by symmetry; IA_ADDR path already clears state) | holds on master |
| REQ-V6C-PARSE-SAFE | The client parses any server reply — truncated, over-long, odd-length, bad compression, over-count — without a crash or a sanitizer fault | Threat 1/2 | `reply-safety/malformed` (8 scenarios) | **F-VLA-SEND** — fails on master, passes on fixes |
| REQ-V6C-NO-UB | The client executes no undefined behaviour on a normal or hostile exchange (checked under UBSan) | Threat 2 | `reply-safety/malformed` | **F-VLA-SEND** |
| REQ-V6C-IANA-EMPTY | When the client holds no IA_NA address, the IA_NA it sends MUST be empty (IA header only) — it must not ship uninitialised stack bytes | RFC 8415 §18.2.1; Threat 4 | `reply-safety/iana_leak` | regression guard for **F-IANA-LEAK** — passes on upstream and on the fix |
| REQ-V6C-PD-EXCLUDE | RFC 6603 Prefix-Exclude sub-option is parsed within the option bounds, with the excluded-prefix arithmetic bounded | RFC 6603 §4.2 | `reply-safety/malformed` (`pd_exclude_trunc`) | holds on master (rewritten upstream `07d324e`) |
| REQ-V6C-STATUSMSG | An over-long status-code message does not overflow or exhaust the stack | Threat 1/4 | `reply-safety/malformed` (`status_huge`) | holds on master |
| REQ-V6C-DNS | A DNS-server option of a non-16-multiple length, and 200 RDNSS entries, are handled without corruption | Threat 1/4 | `reply-safety/malformed` (`dns_odd`, `many_dns`) | holds on master |
| REQ-V6C-DNSSL | A DNS-search name with a bad compression pointer is rejected cleanly (dn_expand bounded) | RFC 8415 §21.24 | `reply-safety/malformed` (`dns_search_junk`) | holds on master |
| REQ-V6C-IAADDR | A truncated IA Address option is rejected, not acted on | RFC 8415 §21.6 | `reply-safety/malformed` (`iaaddr_trunc`) | holds on master |
| REQ-V6C-CAPTIVE | A one-byte captive-portal URI is handled without an over-read | RFC 8910 | `reply-safety/malformed` (`captive_short`) | holds on master |

## Deployment / posture (baseline, host-level)

| ID | Requirement | Source |
|---|---|---|
| REQ-POSTURE-ROOT | The client drops or confines privilege where it can; the state script runs with a controlled environment | EN 303 645 5.6 |
| REQ-POSTURE-BUILD | The shipped binary is built with the hardening flags the distro intends (PIE, RELRO, stack-protector, FORTIFY) | CIS / OpenWrt |

Follow-ups (RA path, S46 env emission, script-env hygiene via `tsapi_trace`) are
tracked in `security-ideas.md`.
