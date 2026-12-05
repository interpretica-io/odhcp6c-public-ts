#!/bin/bash
# Fuzz campaign: run the rig across many seeds, stop at the first sanitizer hit.
set -u
TSD="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/../.." && pwd)"
N="${1:-40}"
SECS="${2:-6}"
VARIANT="${VARIANT:-master-fixes}"
HITDIR=$TSD/build-dut/hits; mkdir -p "$HITDIR"
echo "campaign: $N seeds x ${SECS}s on $VARIANT"
for i in $(seq 1 "$N"); do
  SEED=$((RANDOM*RANDOM + i))
  out=$(cd "$TSD" && SEED=$SEED VARIANT=$VARIANT bash fuzzrig.sh "$SECS" mix 2>&1)
  wd=$(echo "$out" | sed -n 's/.*WD=\(\/tmp[^ ]*\).*/\1/p' | head -1)
  hit=$(echo "$out" | grep -aiE "runtime error|AddressSanitizer|SUMMARY:|heap-buffer|stack-buffer|global-buffer|SEGV|out of bounds|use-after" | grep -avE "dhcpv6.c:887" | head -5)
  if [ -n "$hit" ]; then
    echo "=== HIT seed=$SEED wd=$wd ==="
    echo "$hit"
    cp -a "$wd" "$HITDIR/hit-$SEED" 2>/dev/null
    echo "saved $HITDIR/hit-$SEED"
    echo "ALLHIT: $HITDIR/hit-$SEED seed=$SEED"
    exit 7
  fi
  echo "seed=$SEED clean"
done
echo "campaign done, no hits in $N seeds"
