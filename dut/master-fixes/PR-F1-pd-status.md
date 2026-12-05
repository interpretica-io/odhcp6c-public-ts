# dhcpv6: do not store a prefix the server rejected

When the server rejects an IA Prefix with a non-Success Status Code,
dhcpv6_parse_ia() still stores it and re-requests it in the next IA_PD. The
IA Address path clears update_state in this case; the IA Prefix path does not.

Clear update_state on an IA_PREFIX error status, matching the IA_ADDR path.

Tested: with a server that returns NoPrefixAvail, the client no longer
re-requests the rejected prefix and binds its address.
