# dhcpv6: avoid a zero-length VLA when building IA_NA

On a SOLICIT the client has no IA_NA address, so ia_na_entry_cnt is 0 and
ia_na_array[ia_na_entry_cnt] is a zero-length VLA, undefined behaviour in ISO C
and reported by UBSan on every send.

Size the array to [ia_na_entry_cnt ? ia_na_entry_cnt : 1] and take ia_na_len
from the count, not sizeof(ia_na_array), so an empty IA_NA stays empty.

Tested: UBSan is clean and the IA_NA stays empty on an address-less SOLICIT.
