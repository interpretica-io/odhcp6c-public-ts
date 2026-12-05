# dhcpv6: avoid a zero-length VLA when building IA_NA

dhcpv6_send() declares ia_na_array[ia_na_entry_cnt]. On a SOLICIT the client has
no stored IA_NA address yet, so ia_na_entry_cnt is 0. A zero-length VLA is
undefined behaviour in ISO C, and UBSan reports it on every such send.

The fix sizes the array to [ia_na_entry_cnt ? ia_na_entry_cnt : 1] and ties the
option length to the count: ia_na_len = ia_na_entry_cnt * sizeof(ia_na_array[0]).
Using sizeof(ia_na_array) after the resize would put one never-written element,
28 bytes of uninitialised stack, into an otherwise empty IA_NA. With the length
taken from the count, an empty IA_NA stays empty.

Tested with UBSan: the warning on every SOLICIT is gone, and the IA_NA in a
SOLICIT with no address stays empty.
