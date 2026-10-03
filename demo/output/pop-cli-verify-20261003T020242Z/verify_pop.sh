#!/usr/bin/env bash
# Verification of every `pop` command on a FRESH devnet (pop-cli agent; not the demo script).
# Usage: verify_pop.sh <out-dir>    (from the repository root)
# Records every command, its exit status, duration and output in <out-dir>/transcript.log and a
# one-line-per-step summary in <out-dir>/steps.tsv. Stops the devnet at the end.
set -uo pipefail
REPO=/Users/etairi/dev/research/cardano
OUT=${1:?out dir}
mkdir -p "$OUT"
LOG="$OUT/transcript.log"
TSV="$OUT/steps.tsv"
: > "$LOG"; printf 'step\texpect\texit\tseconds\tcommand\n' > "$TSV"
cd "$REPO"
P="$REPO/target/release/pop"
G="$REPO/devnet"
# shellcheck disable=SC1091
source "$G/env.sh"

# step <name> <expect: ok|fail> <command…>: runs, logs, records; stdout of the command in $LAST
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

{
  echo "# pop-cli verification run $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "machine: $(uname -mrs); $(sysctl -n hw.ncpu) CPUs; uptime: $(uptime)"
  echo "pop binary sha256: $(shasum -a 256 "$P" | cut -c1-64) ($("$P" --version))"
  echo "cardano-cli: $("$CARDANO_CLI" --version | head -1); aiken: $(~/.aiken/bin/aiken --version)"
  echo "rustc: $(rustc --version)"
} >> "$LOG"
echo "== fresh devnet"
step devnet.stop ok "$G/stop.sh"
step devnet.start ok "$G/start.sh"
rm -rf "$REPO/demo/state"

echo "== keys and scripts"
step setup ok "$P" setup
step setup.check_pk ok "$P" setup --check-pk
step onchain.build ok "$P" onchain build
step wallet.new.funder ok "$P" wallet new funder
step wallet.fund.funder ok "$P" wallet fund funder 10000
step deploy ok "$P" deploy --funder funder
step deploy.again ok "$P" deploy --funder funder
step chain.tip ok "$P" chain tip

echo "== griefing: an Info action whose deposit returns to pop_attest's reward account"
RA=$(python3 -c "import json;print(json.load(open('$REPO/deploy/deployment.json'))['pop_attest']['reward_address'])")
GD="$OUT/grief"; mkdir -p "$GD"
step wallet.new.griefer ok "$P" wallet new griefer
step wallet.fund.griefer ok "$P" wallet fund griefer 200
mkdir -p "$REPO/demo/state/anchors"
printf '{"note": "deposit returns to the pop_attest reward account"}\n' > "$REPO/demo/state/anchors/grief.jsonld"
( "$P" gov serve-anchors --port 41180 > "$GD/server.log" 2>&1 & echo $! > "$GD/server.pid" )
sleep 1
GH=$("$CARDANO_CLI" hash anchor-data --file-binary "$REPO/demo/state/anchors/grief.jsonld")
GW=$(python3 -c "import json;print(json.load(open('$REPO/demo/state/wallets/griefer/wallet.json'))['address'])")
GIN=$("$CARDANO_CLI" conway query utxo --address "$GW" --output-json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(max(d, key=lambda k: d[k]["value"]["lovelace"]))')
step grief.action ok "$CARDANO_CLI" conway governance action create-info --testnet --governance-action-deposit 100000000 --deposit-return-stake-address "$RA" --anchor-url http://127.0.0.1:41180/grief.jsonld --anchor-data-hash "$GH" --out-file "$GD/grief.action"
step grief.build ok "$CARDANO_CLI" conway transaction build --testnet-magic 42 --tx-in "$GIN" --proposal-file "$GD/grief.action" --change-address "$GW" --out-file "$GD/grief.body"
step grief.sign ok "$CARDANO_CLI" conway transaction sign --tx-body-file "$GD/grief.body" --signing-key-file "$REPO/demo/state/wallets/griefer/payment.skey" --out-file "$GD/grief.signed"
step grief.submit ok "$CARDANO_CLI" conway transaction submit --testnet-magic 42 --tx-file "$GD/grief.signed"
kill "$(cat "$GD/server.pid")" 2>/dev/null
GRIEF_EPOCH=$("$P" chain tip | python3 -c 'import json,sys; print(json.load(sys.stdin)["epoch"])')
echo "griefing proposal in epoch $GRIEF_EPOCH: the deposit returns when it is removed after epoch $((GRIEF_EPOCH + 6))" | tee -a "$LOG"

echo "== issuer and holders"
step issuer.init ok "$P" issuer init gov-id
step wallet.fund.admin ok "$P" wallet fund gov-id-admin 100
step issuer.register ok "$P" issuer register gov-id
step issuer.register.again fail "$P" issuer register gov-id
for h in alice:1990-04-12:NID-001 bob:1985-11-30:NID-002 carol:2001-02-28:NID-003 dave:1979-07-01:NID-004; do
  IFS=: read -r n dob id <<< "$h"
  step "holder.init.$n" ok "$P" holder init "$n"
  step "holder.request.$n" ok "$P" holder request "$n" --issuer gov-id --full-name "$n" --dob "$dob" --citizenship 1 --id "$id"
  step "issuer.issue.$n" ok "$P" issuer issue gov-id --request "$REPO/demo/state/holders/$n/requests/gov-id.json"
  CRED=$(field credential)
  step "holder.accept.$n" ok "$P" holder accept "$n" --credential "$CRED"
done
step holder.init.mallory ok "$P" holder init mallory
step holder.request.mallory ok "$P" holder request mallory --issuer gov-id --full-name mallory --dob 1990-04-12 --citizenship 1 --id NID-001
step issuer.issue.mallory_refused fail "$P" issuer issue gov-id --request "$REPO/demo/state/holders/mallory/requests/gov-id.json"
step holder.request.alice_renewal ok "$P" holder request alice --issuer gov-id --full-name alice --dob 1990-04-12 --citizenship 1 --id NID-001 --out "$REPO/demo/state/holders/alice/requests/gov-id-renewal.json"
step issuer.issue.alice_renewal ok "$P" issuer issue gov-id --request "$REPO/demo/state/holders/alice/requests/gov-id-renewal.json"
step holder.too_young.init ok "$P" holder init erin
step holder.too_young.request ok "$P" holder request erin --issuer gov-id --full-name erin --dob 2012-01-01 --citizenship 1 --id NID-005
step holder.too_young.issue ok "$P" issuer issue gov-id --request "$REPO/demo/state/holders/erin/requests/gov-id.json"
step holder.too_young.accept ok "$P" holder accept erin --credential "$(field credential)"

echo "== wallets and DReps"
for w in owner proposer relayer drep1 drep2; do step "wallet.new.$w" ok "$P" wallet new "$w"; done
step wallet.fund.owner ok "$P" wallet fund owner 100
step wallet.fund.proposer ok "$P" wallet fund proposer 300
step wallet.fund.relayer ok "$P" wallet fund relayer 200
step wallet.fund.drep1 ok "$P" wallet fund drep1 5000
step wallet.fund.drep2 ok "$P" wallet fund drep2 2000
step drep.register.drep1 ok "$P" drep register drep1
step drep.register.drep2 ok "$P" drep register drep2

echo "== survey and Info action"
# the survey must still be open when the griefing deposit returns (epoch GRIEF_EPOCH + 7):
# create it at least one epoch after the griefing proposal, so end_epoch >= GRIEF_EPOCH + 7
while [ "$("$P" chain tip | python3 -c 'import json,sys; print(json.load(sys.stdin)["epoch"])')" -le "$GRIEF_EPOCH" ]; do sleep 10; done
step survey.create ok "$P" survey create --owner owner --spec "$REPO/demo/fixtures/survey.json"
S=$(field survey_ref)
step gov.info_action ok "$P" gov info-action --proposer proposer --survey "$S"
A=$(field gov_action_id)
step survey.show ok "$P" survey show "$S"
step survey.create.control ok "$P" survey create --owner owner --spec "$REPO/demo/fixtures/survey-no-personhood.json" --end-epoch 60
S0=$(field survey_ref)
step gov.info_action.misaligned_refused fail "$P" gov info-action --proposer proposer --survey "$S0"

vote() { # vote <holder> <answers> [prepare flags…]
  local h=$1 ans=$2; shift 2
  step "vote.prepare.$h" ok "$P" vote prepare "$h" --survey "$S" --issuer gov-id --answers "$ans" "$@"
  local pkg; pkg=$(field package)
  step "relay.build.$h" ok "$P" relay build relayer --package "$pkg"
  BODY=$(field tx_body)
  step "vote.cosign.$h" ok "$P" vote cosign "$h" --tx "$BODY"
  local wit; wit=$(field witness)
  step "relay.submit.$h" ok "$P" relay submit relayer --tx "$BODY" --witness "$wit"
}

echo "== person votes"
vote alice '{"0": "Yes", "1": {"Urgency": 4, "Impact": 5}}'
ALICE_BODY=$BODY
vote bob '{"0": "Yes", "1": [[0, 3], [1, 3]]}'
vote carol '{"0": "No"}'
step vote.prepare.erin_too_young_refused fail "$P" vote prepare erin --survey "$S" --issuer gov-id --answers '{"0": "Yes"}'
step vote.cosign.wrong_holder_refused fail "$P" vote cosign carol --tx "$ALICE_BODY"
step vote.prepare.control_refused fail "$P" vote prepare bob --survey "$S0" --issuer gov-id --answers '{"0": 0}'

echo "== DRep votes with CIP-179 responses"
step drep.vote.drep1 ok "$P" drep vote drep1 --action "$A" --vote yes --survey-response "{\"survey\": \"$S\", \"answers\": {\"0\": \"Yes\"}}"
step drep.vote.drep2 ok "$P" drep vote drep2 --action "$A" --vote no --survey-response "{\"survey\": \"$S\", \"answers\": {\"0\": \"No\"}}"

echo "== vote change and a double-vote attempt"
step vote.change.alice ok "$P" vote change alice --survey "$S" --answers '{"0": "No"}'
PKG=$(field package)
step relay.build.alice_change ok "$P" relay build relayer --package "$PKG"
BODY=$(field tx_body)
step vote.cosign.alice_change ok "$P" vote cosign alice --tx "$BODY"
step relay.submit.alice_change ok "$P" relay submit relayer --tx "$BODY" --witness "$(field witness)"
step vote.cosign.stale_package_refused fail "$P" vote cosign alice --tx "$ALICE_BODY"
vote alice '{"0": "Yes"}' --new-key

echo "== tally"
step tally ok "$P" tally --survey "$S"
REPORT_DIR=$(dirname "$(field report)")
step tally.offline ok "$P" tally --offline "$REPORT_DIR"
step tally.control ok "$P" tally --survey "$S0"
step wallet.show ok "$P" wallet show
step status ok "$P" status

echo "== non-zero reward balance: wait for the griefing deposit to return, then vote (dave)"
WANT=$((GRIEF_EPOCH + 7))
while :; do
  E=$("$P" chain tip | python3 -c 'import json,sys; print(json.load(sys.stdin)["epoch"])')
  BAL=$("$CARDANO_CLI" conway query stake-address-info --address "$RA" --output-json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["rewardAccountBalance"])')
  [ "$BAL" -gt 0 ] && break
  [ "$E" -gt "$WANT" ] && break
  sleep 20
done
echo "epoch $E, pop_attest reward balance $BAL lovelace" | tee -a "$LOG"
vote dave '{"0": "Abstain"}'
BAL2=$("$CARDANO_CLI" conway query stake-address-info --address "$RA" --output-json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["rewardAccountBalance"])')
echo "after dave's vote: pop_attest reward balance $BAL2 lovelace (was $BAL)" | tee -a "$LOG"
step tally.final ok "$P" tally --survey "$S"
cp -R "$REPORT_DIR" "$OUT/report"

echo "== stop"
step devnet.stop.final ok "$G/stop.sh"
rm -f "$OUT/.stderr"
echo "verdicts: $(grep -c ^PASS "$OUT/verdicts.txt") PASS, $(grep -c ^FAIL "$OUT/verdicts.txt") FAIL"
