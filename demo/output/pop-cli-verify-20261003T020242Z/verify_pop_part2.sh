#!/usr/bin/env bash
# Part 2 of the pop verification (same devnet and state as part 1): the pop_attest reward balance
# made non-zero by a governance deposit return, and a vote that withdraws it. Then the final
# tallies, the per-transaction costs, and the devnet stop.
# Usage: verify_pop_part2.sh <out-dir of part 1> <survey S of part 1> <griefing epoch>
set -uo pipefail
REPO=/Users/etairi/dev/research/cardano
OUT=${1:?out dir}; S=${2:?survey}; GRIEF_EPOCH=${3:?griefing epoch}
LOG="$OUT/transcript-part2.log"
TSV="$OUT/steps.tsv"
: > "$LOG"
cd "$REPO"
P="$REPO/target/release/pop"
G="$REPO/devnet"
# shellcheck disable=SC1091
source "$G/env.sh"
LAST=""
step() {
  local name=$1 expect=$2; shift 2
  local t0 t1 rc
  printf '\n### %s  [%s]  %s\n$ %s\n' "$name" "$(date -u +%H:%M:%SZ)" "$(uptime | sed 's/.*load averages*: //')" "$*" >> "$LOG"
  t0=$(python3 -c 'import time; print(time.time())')
  LAST=$("$@" 2> "$OUT/.stderr")
  rc=$?
  t1=$(python3 -c 'import time; print(time.time())')
  cat "$OUT/.stderr" >> "$LOG"; printf '%s\n' "$LAST" >> "$LOG"
  local secs; secs=$(python3 -c "print(f'{$t1-$t0:.1f}')")
  printf '[exit %s, %ss]\n' "$rc" "$secs" >> "$LOG"
  printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$expect" "$rc" "$secs" "$*" >> "$TSV"
  local verdict=PASS
  if [ "$expect" = ok ] && [ "$rc" -ne 0 ]; then verdict=FAIL; fi
  if [ "$expect" = fail ] && [ "$rc" -eq 0 ]; then verdict=FAIL; fi
  echo "$verdict $name (exit $rc, ${secs}s)"
  printf '%s %s\n' "$verdict" "$name" >> "$OUT/verdicts.txt"
  return 0
}
field() { printf '%s\n' "$LAST" | awk -v k="$1:" '$1==k {print $2}' | tail -1; }
epoch() { "$P" chain tip | python3 -c 'import json,sys; print(json.load(sys.stdin)["epoch"])'; }
RA=$(python3 -c "import json;print(json.load(open('$REPO/deploy/deployment.json'))['pop_attest']['reward_address'])")
balance() { "$CARDANO_CLI" conway query stake-address-info --address "$RA" --output-json | python3 -c 'import json,sys; i=json.load(sys.stdin)[0]; print(i["rewardAccountBalance"], json.dumps(i["govActionDeposits"]))'; }

echo "# part 2 $(date -u +%Y-%m-%dT%H:%M:%SZ): survey S = $S, griefing proposal in epoch $GRIEF_EPOCH; uptime $(uptime)" >> "$LOG"
echo "== a survey that is open when the deposit returns"
# an explicit end epoch well after any plausible return epoch (no Info action links this one)
step survey.create.s2 ok "$P" survey create --owner owner --spec "$REPO/demo/fixtures/survey.json" --end-epoch 40
S2=$(field survey_ref)

echo "== wait for the griefing deposit to return to pop_attest's reward account"
while :; do
  E=$(epoch); read -r BAL DEPOSITS <<< "$(balance)"
  echo "epoch $E: pop_attest reward balance $BAL lovelace, pending deposits $DEPOSITS" >> "$LOG"
  [ "$BAL" -gt 0 ] && break
  [ "$E" -gt $((GRIEF_EPOCH + 9)) ] && break
  sleep 20
done
echo "deposit returned: epoch $E (griefing proposal in epoch $GRIEF_EPOCH, expiresAfter $((GRIEF_EPOCH + 6))), balance $BAL lovelace" | tee -a "$LOG"

echo "== a vote that withdraws the non-zero balance"
step vote.prepare.dave ok "$P" vote prepare dave --survey "$S2" --issuer gov-id --answers '{"0": "Abstain"}'
PKG=$(field package)
step relay.build.dave ok "$P" relay build relayer --package "$PKG"
BODY=$(field tx_body)
step vote.cosign.dave ok "$P" vote cosign dave --tx "$BODY"
step relay.submit.dave ok "$P" relay submit relayer --tx "$BODY" --witness "$(field witness)"
read -r BAL2 _ <<< "$(balance)"
echo "after dave's vote: pop_attest reward balance $BAL2 lovelace (was $BAL)" | tee -a "$LOG"

echo "== final tallies"
step tally.s2 ok "$P" tally --survey "$S2"
cp -R "$(dirname "$(field report)")" "$OUT/report-s2"
step tally.s.final ok "$P" tally --survey "$S"
cp -R "$(dirname "$(field report)")" "$OUT/report-s"
step tally.s.offline ok "$P" tally --offline "$OUT/report-s"
python3 "$(dirname "$0")/tx_costs.py" "$REPO/demo/state/tx" > "$OUT/costs.tsv"
step status.final ok "$P" status

echo "== stop"
step devnet.stop.final ok "$G/stop.sh"
rm -f "$OUT/.stderr"
echo "verdicts: $(grep -c ^PASS "$OUT/verdicts.txt") PASS, $(grep -c ^FAIL "$OUT/verdicts.txt") FAIL"
