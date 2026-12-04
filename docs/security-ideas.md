# Security test ideas

Each idea → the test that implements it, or `rejected: reason`. Sources:
threats (`threat-model.md`), findings (`findings-intake.md`), domain pitfalls
(`domain.md`), the negative side of each control.

| Idea | Source | Implemented by / disposition |
|---|---|---|
| A prefix the server rejected (error Status Code) is installed and re-requested | finding F-PD-STATUS | `reply-safety/pd_status` (exists) |
| Zero-length VLA on every SOLICIT (UBSan) | finding F-VLA-SEND | `reply-safety/malformed` (any scenario; exists) |
| Over-long status-code message → stack exhaustion / overflow | threat (malformed) | `reply-safety/malformed` (`status_huge`) |
| DNS-server option of a non-16-multiple length | threat (malformed) | `reply-safety/malformed` (`dns_odd`) |
| 200 RDNSS entries → resource growth / overrun | threat (malformed) | `reply-safety/malformed` (`many_dns`) |
| DNS-search name with a bad compression pointer | threat (malformed) | `reply-safety/malformed` (`dns_search_junk`) |
| Truncated IA Address option acted on | threat (malformed) | `reply-safety/malformed` (`iaaddr_trunc`) |
| One-byte captive-portal URI over-read | threat (malformed) | `reply-safety/malformed` (`captive_short`) |
| Truncated RFC 6603 Prefix-Exclude sub-option | threat (malformed) | `reply-safety/malformed` (`pd_exclude_trunc`) |
| Functional: acquire and report an address and a prefix | domain | `client-lifecycle/lifecycle` |
| Rogue RA: RDNSS/DNSSL/RIO/PIO length edges, captive-portal URI | threat (RA path) | `planned`: rogue side gains a raw-ICMPv6 RA sender; the audit found the RA parser memory-safe, so this is coverage |
| S46 (MAP-E/MAP-T/LW) option-record bounds in `script.c` env emission | threat (malformed) | `planned`: adds S46 scenarios to the rogue server |
| Spoofed RECONFIGURE without a valid auth / replay | threat (spoofing) | `planned`: audit found the RKAP path correct; a negative test proves the gate holds |
| Secrets / uninitialised bytes leaked to the state script env | derived | folded into `tsapi_trace` env capture on the safety group (the lifecycle test already reads the env dump) |
| Uninitialised DNSSL alignment tail (`O-RA-ENTRY-STALE`) | observation | `rejected as standalone`: not observable (never transmitted; read is `auxlen`-bounded) — logged in `findings-intake.md` |
| Downgrade / TLS | — | `rejected: odhcp6c speaks no TLS` |
| Update-channel tampering | — | `rejected: odhcp6c is not an updater` |

Every implemented idea maps to a row in `requirements.md` and a test in a
security or functional group. Rejections with a judgement call are also in
`decisions.md` or `findings-intake.md`.
