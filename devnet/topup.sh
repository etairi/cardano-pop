#!/usr/bin/env bash
# Fund an address from the devnet faucet and wait until the node sees the funds.
#
#   ./topup.sh <bech32-address> <ada> [--no-wait]
#
# Uses the yaci-cli admin API: POST $ADMIN_URL/local-cluster/api/addresses/topup with
# {"address": ..., "adaAmount": ...}; the response is {"status": true, "message": "Topup successful"}
# and carries no tx hash, so confirmation is detected as the address balance (cardano-cli query
# utxo through the node socket) growing by at least <ada> ADA. <ada> must be a positive decimal
# integer of at most 11 digits; leading zeros are dropped (007 -> 7), because the admin API answers
# HTTP 500 to a JSON number with leading zeros and 11 digits keep `ada * 10^6` far below 2^63.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/lib.sh"

[ $# -ge 2 ] || die "usage: $0 <bech32-address> <ada> [--no-wait]"
addr="$1" ada="$2" wait=1
[ "${3:-}" = "--no-wait" ] && wait=0
is_positive_int "$ada" 11 || die "<ada> must be a positive integer of at most 11 digits, got '$ada'"
ada=$((10#$ada))
case "$addr" in addr_test1*) ;; *) die "expected a testnet bech32 address (addr_test1...), got '$addr'" ;; esac
devnet_running || die "the devnet is not running (./start.sh)"

balance() {
  "$CARDANO_CLI" conway query utxo --address "$addr" --testnet-magic "$TESTNET_MAGIC" --output-json |
    python3 -c 'import json,sys; print(sum(u["value"]["lovelace"] for u in json.load(sys.stdin).values()))'
}

before="$(balance)"
resp="$(curl -fsS --max-time 60 -X POST "$ADMIN_URL/local-cluster/api/addresses/topup" \
  -H 'Content-Type: application/json' -d "{\"address\":\"$addr\",\"adaAmount\":$ada}")" ||
  die "topup request failed"
printf '%s' "$resp" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("status") is True else 1)' ||
  die "topup refused: $resp"
log "topup accepted: $resp"
[ "$wait" -eq 1 ] || exit 0

want=$((before + ada * 1000000))
i=0
while [ "$i" -lt 60 ]; do
  now="$(balance)"
  if [ "$now" -ge "$want" ]; then
    log "confirmed: $addr holds $now lovelace (was $before)"
    exit 0
  fi
  sleep 1
  i=$((i + 1))
done
die "not confirmed after 60 s (balance $now lovelace, expected >= $want)"
