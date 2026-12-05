# dhcpv6: do not store a prefix the server rejected

dhcpv6_parse_ia() keeps a prefix even after the server rejects it with a
non-Success Status Code. The IA Address path clears update_state in that case;
the IA Prefix path does not, so the prefix still reaches odhcp6c_update_entry(),
lands in STATE_IA_PD, and goes back out in the next IA_PD request. RFC 8415
21.22 says the Status Code reports the status of the enclosing IA Prefix, so the
client should not act on a prefix the server refused.

The fix clears update_state on an IA_PREFIX error status, the same way the
IA_ADDR path already does.

Tested against a server that advertises a prefix with NoPrefixAvail: before the
fix the client re-requests that prefix and never binds; after it, the client
drops the prefix and binds its address.
