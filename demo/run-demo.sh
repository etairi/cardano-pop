#!/usr/bin/env bash
#
# run-demo.sh — the end-to-end demonstration of the personhood-gated CIP-179 PoC (docs/SPEC.md
# v1.2): "a personhood-weighted Info-action signal that runs alongside stake-weighted DRep
# voting", the TRL3 demonstrator of the IOR memo.
#
# It drives the whole flow on a FRESH local devnet with the `pop` tool (crates/pop-cli), plus
# helpers (demo/lib/adversary.py) for the parts `pop` deliberately does not do because they model
# misbehaving clients: a bare CIP-179 response with no attestation (a Sybil), `pop_attest`
# redeemers that are forged or misplaced, and issuer_registry Register transactions for issuer
# keys of small order (built with cardano-cli; pop-core refuses such keys).
#
# The scenario (see demo/README.md):
#   0. fresh devnet; build the CLI; pop setup / onchain build / deploy.
#   1. a mock national-ID issuer registers in the on-chain issuer registry. An adversary's Register
#      transactions for the two issuer keys of small order with x = 0, (0, 1) and (0, q-1), are
#      refused by issuer_registry when built; the same construction with a key of prime order
#      passes the evaluator (a control, not submitted). The refused script contexts are replayed
#      offline (lib/small_order_replay.py): issuer_registry without the small-order line accepts them.
#   2. six persons (Alice, Bob, Carol, Dave, Erin adults; Frank underage) get credentials; a Sybil
#      issuance (Mallory, re-using Alice's national id with a fresh key) is refused by the issuer.
#   3. two DReps (Whale 9,000 ADA, Minnow 300 ADA) register and self-delegate.
#   4. the survey owner creates a CIP-179 survey ("Should Cardano fund a personhood pilot?") with
#      a personhood policy (key 9) anchoring the issuer, linked from an Info action.
#   5. the DReps vote on the Info action (Whale No, Minnow Yes) and answer the survey as DReps.
#   6. persons vote through a relayer (Alice Yes, Bob No, Carol Yes, Dave Yes, Erin No); Frank's
#      attempt fails (underage); Alice changes her vote to No; Bob double-votes with a second key
#      (same nullifier); a Sybil answers without personhood; two regression transactions go on
#      chain (a phase-2-invalid one carrying an attestation, and one whose attestation-shaped
#      redeemer belongs to a second, always-succeeding script withdrawal); two forgeries are
#      rejected by pop_attest when the relayer builds them.
#   7. the tally: stake-weighted DRep result next to the one-person-one-vote result.
#   8. the final report is copied to demo/output/.
#   9. the devnet is stopped.
#
# Expected one-person-one-vote result: Alice No, Bob Yes (his latest key), Carol Yes, Dave Yes,
# Erin No -> Yes 3 / No 2, with the Sybil excluded. The stake-weighted DRep outcome is No (Whale
# outweighs Minnow): the two signals DISAGREE, which is the whole point of the demonstrator.
#
# Usage:   demo/run-demo.sh
# Needs:   the Groth16 keys artifacts/keys/attest.{pk,vk} (checked first; never regenerated).
# Output:  demo/output/report.{md,html,json}, demo/output/transcript.log, and a timestamped
#          archive demo/output/run-<UTC>/ with the full transcript, step timings and tx costs.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$REPO"

P="$REPO/target/release/pop"
G="$REPO/devnet"
LIB="$REPO/demo/lib"
FIX="$REPO/demo/fixtures"
export POP_STATE="$REPO/demo/state"
# lib/adversary.py imports onchain/scripts/plutus_data.py: write no bytecode there
export PYTHONDONTWRITEBYTECODE=1

# The existing Groth16 keys must be present. If both files were missing, `pop setup` (step 0)
# would run a NEW single-party setup, which changes circuit_id and every verifier hash the
# documents quote. Checked before anything is written and before the devnet is touched.
for k in attest.pk attest.vk; do
  if [ ! -f "$REPO/artifacts/keys/$k" ]; then
    echo "FATAL: artifacts/keys/$k is missing (it is part of the repository:" \
      "git checkout -- artifacts/keys restores it); the demo uses the existing Groth16 keys" \
      "(circuit_id 36de50bc…211c) and never runs a new setup" >&2
    exit 1
  fi
done

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
RUN="$REPO/demo/output/run-$STAMP"
mkdir -p "$RUN"
LOG="$RUN/transcript.log"
TSV="$RUN/steps.tsv"
TMP_OUT="$RUN/.out"; TMP_ERR="$RUN/.err"
: >"$LOG"
printf 'label\texpect\texit\tseconds\tcommand\n' >"$TSV"

# ---------------------------------------------------------------------------------- utilities
now_s() { python3 -c 'import time; print(f"{time.time():.3f}")'; }
# the 1-, 5- and 15-minute load averages as "2.85 5.71 5.83" on every platform (Linux's uptime
# prints "2.85, 5.71, 5.83", which lib/phase_times.py would not read)
loadavg() { python3 -c 'import os; print("%.2f %.2f %.2f" % os.getloadavg())'; }
utc() { date -u +%H:%M:%SZ; }

# tee a line to the terminal and the transcript
emit() { printf '%s\n' "$*" | tee -a "$LOG" >/dev/null; printf '%s\n' "$*"; }

banner() {
  emit ""
  emit "==================================================================================="
  emit "## $*"
  emit "==================================================================================="
}
say() { emit "  $*"; }

# run a command, capturing stdout in LAST and echoing stderr+stdout to the terminal and log
RC=0; LAST=""
run_logged() {
  local label=$1; shift
  { printf '\n### %s  [%s]  load %s\n$ %s\n' "$label" "$(utc)" "$(loadavg)" "$*"; } >>"$LOG"
  local t0 t1; t0=$(now_s)
  set +e
  "$@" >"$TMP_OUT" 2>"$TMP_ERR"
  RC=$?
  set -e
  t1=$(now_s)
  LAST=$(cat "$TMP_OUT")
  # show stderr (progress/warnings) then stdout (results)
  cat "$TMP_ERR" | tee -a "$LOG"
  cat "$TMP_OUT" | tee -a "$LOG"
  local secs; secs=$(python3 -c "print(f'{$t1 - $t0:.1f}')")
  printf '[exit %s, %ss]\n' "$RC" "$secs" >>"$LOG"
  printf '%s\t%s\t%s\t%s\t%s\n' "$label" "${EXPECT:-ok}" "$RC" "$secs" "$*" >>"$TSV"
  LAST_SECS=$secs
}

die() { emit ""; emit "FATAL: $*"; emit "transcript: $LOG"; exit 1; }

# a step that must succeed
step() {
  local label=$1; shift
  EXPECT=ok run_logged "$label" "$@"
  [ "$RC" -eq 0 ] || die "step '$label' failed (exit $RC); see the transcript"
  say "ok   $label  (${LAST_SECS}s)"
}

# a step that must FAIL (an expected refusal); $2 is a human note about why, $3 an extended
# regular expression its output must match (so a crash or a broken argument list is not taken
# for the expected refusal)
step_fail() {
  local label=$1 note=$2 pattern=$3; shift 3
  EXPECT=fail run_logged "$label" "$@"
  [ "$RC" -ne 0 ] || die "step '$label' was expected to fail but SUCCEEDED"
  cat "$TMP_ERR" "$TMP_OUT" | grep -Eq -- "$pattern" ||
    die "step '$label' failed (exit $RC), but not with the expected refusal /$pattern/; see the transcript"
  say "ok   $label  refused as expected (exit $RC): $note"
}

# the value of a `key: value` line from the last step's stdout (last occurrence wins)
field() { printf '%s\n' "$LAST" | awk -v k="$1:" '$1==k {v=$2} END{print v}'; }

# the reason of the last (failed) `transaction build`, from its stderr: which script failed and
# how (cardano-cli runs the ledger's Plutus evaluator in-process before anything is submitted)
reject_line() {
  local which why
  which=$(grep -m1 -E 'the script for (withdrawal|policyId)' "$TMP_ERR" | sed 's/^[[:space:]]*//; s/[[:space:]]*failed with:.*$/ failed/')
  why=$(grep -m1 -E 'The machine terminated' "$TMP_ERR" | sed 's/^[[:space:]]*//')
  echo "${which:-script evaluation failed}: ${why:-see the transcript}"
}

# waits (up to 120 s) until the node's UTxO set holds the output TXIN
wait_utxo() {
  for _ in $(seq 1 240); do
    "$CARDANO_CLI" conway query utxo --tx-in "$1" --testnet-magic "$TESTNET_MAGIC" --output-json 2>/dev/null | grep -q "${1%#*}" && return 0
    sleep 0.5
  done
  die "output $1 did not appear within 120 s"
}

# waits (up to 60 s) until Yaci Store has indexed TXID, and prints its block height
wait_indexed() {
  for _ in $(seq 1 120); do
    curl -fs "$YACI_STORE_URL/txs/$1" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["block_height"])' 2>/dev/null && return 0
    sleep 0.5
  done
  die "Yaci Store did not index $1 within 60 s"
}

# a field from a state JSON file
json_field() { python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }

# the largest pure UTxO reference at an address
largest_utxo() {
  "$CARDANO_CLI" conway query utxo --address "$1" --testnet-magic "$TESTNET_MAGIC" --output-json |
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(max(d, key=lambda k: d[k]["value"]["lovelace"]))'
}

stop_devnet() { "$G/stop.sh" >>"$LOG" 2>&1 || true; }

on_exit() {
  local rc=$?
  # always leave the devnet stopped
  if [ -f "$RUN/.started" ]; then
    emit ""
    emit "stopping the devnet"
    stop_devnet
  fi
  cp -f "$LOG" "$REPO/demo/output/transcript.log" 2>/dev/null || true
  rm -f "$TMP_OUT" "$TMP_ERR"
  if [ "$rc" -ne 0 ]; then
    emit "demo FAILED (exit $rc); transcript: $LOG"
  fi
}
trap on_exit EXIT

# --------------------------------------------------------------------------------------- start
DEMO_T0=$(now_s)
{
  echo "# personhood-gated CIP-179 demo — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "machine: $(uname -mrs); $(getconf _NPROCESSORS_ONLN 2>/dev/null || echo '?') CPUs; uptime: $(uptime)"
} >>"$LOG"

banner "0. Fresh devnet, build the CLI, keys and on-chain scripts"
say "A disposable single-node Conway devnet (Yaci DevKit, protocol version 11 as mainnet)."
step devnet.stop "$G/stop.sh"
step devnet.start "$G/start.sh"
touch "$RUN/.started"
# shellcheck disable=SC1091
source "$G/env.sh"
rm -rf "$REPO/demo/state"

say "Building the release binary (cargo build --release -p pop-cli)."
step cli.build cargo build --release -p pop-cli
say "pop version: $("$P" --version); cardano-cli: $("$CARDANO_CLI" --version | head -1)"

step setup "$P" setup
CIRCUIT_ID=$(field circuit_id)
say "Groth16 keys kept (the verifying key must stay stable); circuit_id $CIRCUIT_ID"
step onchain.build "$P" onchain build
step wallet.new.funder "$P" wallet new funder
step wallet.fund.funder "$P" wallet fund funder 1000
step deploy "$P" deploy --funder funder
say "Reference scripts published and pop_attest's reward account registered (its publish handler ran)."

banner "1. The issuer: 'Mock National ID Authority'"
say "A mock personhood-credential issuer (zkbk Schnorr/Jubjub key). Its PAV oracle certifies at"
say "most one PRF key per real-world identifier — the issuer's Sybil-resistance duty in the paper."
step issuer.init "$P" issuer init mock-nid
step wallet.fund.admin "$P" wallet fund mock-nid-admin 100
step issuer.register "$P" issuer register mock-nid
ISSUER_REF=$(field issuer_ref)
say "On-chain issuer registry entry: $ISSUER_REF"
say "At registration the registry script checked that ipk is a Jubjub point not of small order and"
say "that the datum's prf_base is H(ipk), from a hint (SPEC v1.2 §6.1)."

say ""
say "-- An adversary registers issuer keys of SMALL ORDER: the identity (0, 1) and (0, q-1) of order 2. --"
say "The circuit binds the issuer key only through ipk_x and forces the key into the prime-order"
say "subgroup, where x = 0 is the identity, under which anyone can sign: an entry with either key would"
say "let anyone forge credentials for any number of nullifiers. Each Register is correct in every"
say "other respect (the true H(ipk) with a valid hint, datum integers in [0, q), a 28-byte admin that"
say "signs, the one-shot NFT named after a spent seed, an NFT-only registry output with the inline"
say "datum) and is built with cardano-cli (pop-core refuses such keys before building). Control: the"
say "same construction from the same seed with a key of prime order passes the evaluator; it is not"
say "submitted. cardano-cli conway transaction build runs issuer_registry's minting purpose in the"
say "ledger's evaluator, so nothing reaches the node."
SO="$RUN/small-order"; mkdir -p "$SO"
step small_order.wallet.new "$P" wallet new squatter
step small_order.wallet.fund "$P" wallet fund squatter 20
SQ_WALLET="$REPO/demo/state/wallets/squatter/wallet.json"
SQ_SEED=$(largest_utxo "$(json_field "$SQ_WALLET" address)")
REGISTRY_POLICY=$(json_field "$REPO/deploy/deployment.json" registry_policy)
REGISTRY_ADDR=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["issuer_registry"]["address"])' "$REPO/deploy/deployment.json")
"$CARDANO_CLI" conway query protocol-parameters --testnet-magic "$TESTNET_MAGIC" --out-file "$SO/pp.json"
for key in prime identity order2; do
  step "small_order.$key.files" python3 "$LIB/adversary.py" register-entry --key "$key" --seed "$SQ_SEED" \
    --wallet "$SQ_WALLET" --deployment "$REPO/deploy/deployment.json" --pp "$SO/pp.json" --out-dir "$SO/$key"
  SO_ARGS=(); while IFS= read -r l; do SO_ARGS+=("$l"); done <"$SO/$key/build-args.txt"
  if [ "$key" = prime ]; then
    step small_order.prime.build "$CARDANO_CLI" conway transaction build --testnet-magic "$TESTNET_MAGIC" \
      "${SO_ARGS[@]}" --out-file "$SO/prime/body.json"
    printf '%s\n' "$LAST" >"$SO/prime/build.out"; echo "$RC" >"$SO/prime/build.exit"
    say "control (prime-order key): accepted by the evaluator; $(tr -s '\n' ' ' <"$SO/prime/build.out")(not submitted)"
  else
    step_fail "small_order.$key.build" "issuer_registry refuses an ipk of small order (SPEC v1.2 §6.1)" \
      'the script for policyId 0 .*failed with' \
      "$CARDANO_CLI" conway transaction build --testnet-magic "$TESTNET_MAGIC" "${SO_ARGS[@]}" --out-file "$SO/$key/body.json"
    cp "$TMP_ERR" "$SO/$key/build.err"; echo "$RC" >"$SO/$key/build.exit"
    grep -q "Script hash: 581c$REGISTRY_POLICY" "$SO/$key/build.err" &&
      grep -q "ScriptInfo: MintingScript $REGISTRY_POLICY" "$SO/$key/build.err" ||
      die "the $key Register was refused, but not by issuer_registry $REGISTRY_POLICY minting; see the transcript"
    say "evaluation: $(reject_line) (script $REGISTRY_POLICY)"
  fi
done
"$CARDANO_CLI" conway query utxo --address "$REGISTRY_ADDR" --testnet-magic "$TESTNET_MAGIC" --output-json >"$SO/registry-utxos.json"
say "The registry address afterwards: $(python3 -c '
import json, sys
u = json.load(open(sys.argv[1]))
names = sorted(n for v in u.values() for n in v["value"].get(sys.argv[2], {}))
print(f"{len(u)} UTxO(s), registry NFTs {[n[:16] + chr(8230) for n in names]}")' "$SO/registry-utxos.json" "$REGISTRY_POLICY") (the honest entry is $ISSUER_REF)."
say "Which rule refused them: each refused build printed the script and its complete script context;"
say "they are replayed offline (no devnet) with the deployed issuer_registry and with a build of it"
say "without the small-order line."
step small_order.replay python3 "$LIB/small_order_replay.py" "$RUN"
say "replay: on each refused context the deployed issuer_registry fails and the same script without"
say "the small-order line succeeds, so the small-order rule, and no other rule, refused them."

banner "2. Six persons get credentials; a Sybil issuance is refused"
say "Issuance is entirely off-chain (Schnorr proofs of knowledge of K and of the holder key)."
make_holder() { # make_holder NAME DOB NID
  local name=$1 dob=$2 nid=$3
  step "holder.init.$name" "$P" holder init "$name"
  step "holder.request.$name" "$P" holder request "$name" --issuer mock-nid --full-name "$name" --dob "$dob" --citizenship 1 --id "$nid"
  step "issuer.issue.$name" "$P" issuer issue mock-nid --request "$REPO/demo/state/holders/$name/requests/mock-nid.json"
  local cred; cred=$(field credential)
  step "holder.accept.$name" "$P" holder accept "$name" --credential "$cred"
}
for person in "alice:1990-04-12:NID-001" "bob:1985-11-30:NID-002" "carol:2001-02-28:NID-003" "dave:1979-07-01:NID-004" "erin:1996-09-09:NID-005"; do
  IFS=: read -r n dob nid <<<"$person"
  make_holder "$n" "$dob" "$nid"
done
say "Alice..Erin are adults with unexpired credentials."

say ""
say "Frank is underage (born 2012-01-01): he gets a credential, but cannot attest later."
make_holder frank 2012-01-01 NID-006

say ""
say "Mallory tries a SECOND credential under Alice's national id (NID-001) with a fresh key K."
step "holder.init.mallory" "$P" holder init mallory
step "holder.request.mallory" "$P" holder request mallory --issuer mock-nid --full-name mallory --dob 1988-03-03 --citizenship 1 --id NID-001
step_fail "issuer.issue.mallory" "PAV oracle: one PRF key per identifier (a different P_U for a known id is refused)" \
  'PAV oracle: identifier already holds a credential for another PRF key' \
  "$P" issuer issue mock-nid --request "$REPO/demo/state/holders/mallory/requests/mock-nid.json"

banner "3. Two DReps register and self-delegate"
say "Whale delegates 9,000 ADA to its own DRep; Minnow delegates 300 ADA."
step wallet.new.whale "$P" wallet new whale
step wallet.new.minnow "$P" wallet new minnow
step wallet.fund.whale "$P" wallet fund whale 9000
step wallet.fund.minnow "$P" wallet fund minnow 300
step drep.register.whale "$P" drep register whale
WHALE_DREP=$(field drep_key_hash)
step drep.register.minnow "$P" drep register minnow
MINNOW_DREP=$(field drep_key_hash)
say "Whale DRep $WHALE_DREP ; Minnow DRep $MINNOW_DREP"

banner "4. The survey and the Info action"
say "A CIP-179 v5 survey: single-choice 'Should Cardano fund a personhood pilot?' [Yes, No, Abstain],"
say "eligible roles DRep(0) and Keyholder(4), and key 9 anchoring the issuer's registry entry."
step wallet.new.owner "$P" wallet new owner
step wallet.new.proposer "$P" wallet new proposer
step wallet.fund.owner "$P" wallet fund owner 100
step wallet.fund.proposer "$P" wallet fund proposer 300
step wallet.new.relayer "$P" wallet new relayer
step wallet.fund.relayer "$P" wallet fund relayer 500

# survey + Info action must land in one epoch (CIP-179: end_epoch = proposal epoch +
# govActionLifetime). --min-epoch-slots keeps a wide margin; retry if an epoch boundary still slips in.
S=""; ACTION=""; END_EPOCH=""
for attempt in 1 2 3; do
  step "survey.create.try$attempt" "$P" survey create --owner owner --spec "$FIX/pilot-survey.json" --min-epoch-slots 150
  S=$(field survey_ref); END_EPOCH=$(field end_epoch)
  EXPECT=ok run_logged "gov.info_action.try$attempt" "$P" gov info-action --proposer proposer --survey "$S"
  if [ "$RC" -eq 0 ]; then
    ACTION=$(field gov_action_id)
    say "ok   survey $S ; Info action $ACTION"
    break
  fi
  say "info-action did not align (epoch likely rolled); recreating the survey (attempt $attempt)"
  ACTION=""
done
[ -n "$ACTION" ] || die "gov info-action failed in all 3 attempts (an epoch boundary each time, or another error such as a busy anchor port, 41179 or POP_ANCHOR_PORT: see the transcript)"
step survey.show "$P" survey show "$S"
say "end_epoch = $END_EPOCH = the Info action's expiry epoch (checked by 'gov info-action')."

banner "5. The DReps vote on the Info action (ledger) and answer the survey"
say "Whale votes No, Minnow votes Yes — the stake-weighted ledger signal. Each also answers the"
say "survey as a DRep (role 0) in the same transaction (mechanism B binding + mechanism A)."
step drep.vote.whale "$P" drep vote whale --action "$ACTION" --vote no --survey-response "{\"survey\": \"$S\", \"answers\": {\"0\": \"No\"}}"
step drep.vote.minnow "$P" drep vote minnow --action "$ACTION" --vote yes --survey-response "{\"survey\": \"$S\", \"answers\": {\"0\": \"Yes\"}}"

banner "6. Persons vote through a relayer"
say "Each vote: the voter proves the Groth16 attestation (vote prepare), a relayer builds and pays"
say "for the transaction (relay build: cardano-cli runs pop_attest with the ledger's evaluator), the"
say "voter co-signs as its fresh key kh after checking what the body carries and that it expires"
say "within the TTL (vote cosign), and the relayer submits (relay submit; the node runs pop_attest again)."

# guard against a UTC-midnight boundary mid-voting (attestation validity is per UTC day)
MS_TO_MIDNIGHT=$(python3 -c 'import time; D=86400000; print(D-(int(time.time()*1000)%D))')
if [ "$MS_TO_MIDNIGHT" -lt 1200000 ]; then
  say "within 20 min of UTC midnight; waiting for the next day so all attestations share today..."
  sleep $(python3 -c "print($MS_TO_MIDNIGHT//1000 + 15)")
fi

CAROL_PKG=""
person_vote() { # person_vote NAME 'ANSWERS' [extra prepare flags...]
  local name=$1 answers=$2; shift 2
  step "vote.prepare.$name" "$P" vote prepare "$name" --survey "$S" --issuer mock-nid --answers "$answers" "$@"
  local pkg kh; pkg=$(field package); kh=$(field kh)
  say "$name: kh=$kh nullifier=$(field nullifier)"
  step "relay.build.$name" "$P" relay build relayer --package "$pkg"
  local body; body=$(field tx_body)
  step "vote.cosign.$name" "$P" vote cosign "$name" --tx "$body"
  local wit; wit=$(field witness)
  step "relay.submit.$name" "$P" relay submit relayer --tx "$body" --witness "$wit"
  LAST_KH=$kh; LAST_PKG=$pkg
}

say ""
say "-- Alice Yes, Bob No, Carol Yes, Dave Yes, Erin No --"
person_vote alice '{"0": "Yes"}'; ALICE_KH=$LAST_KH
person_vote bob   '{"0": "No"}';  BOB_KH1=$LAST_KH
person_vote carol '{"0": "Yes"}'; CAROL_PKG=$LAST_PKG; CAROL_KH=$LAST_KH
person_vote dave  '{"0": "Yes"}'
person_vote erin  '{"0": "No"}'

say ""
say "-- Frank is underage: 'vote prepare' refuses before any proof (the circuit would be unsatisfiable) --"
step_fail "vote.prepare.frank" "credential not adult on the voting day" \
  'does not make the holder eligible on day' \
  "$P" vote prepare frank --survey "$S" --issuer mock-nid --answers '{"0": "Yes"}'

say ""
say "-- Alice changes her vote to No: a plain Keyholder response by her existing kh, no new proof --"
step vote.change.alice "$P" vote change alice --survey "$S" --answers '{"0": "No"}'
ACH_PKG=$(field package)
step relay.build.alice_change "$P" relay build relayer --package "$ACH_PKG"
ACH_BODY=$(field tx_body)
step vote.cosign.alice_change "$P" vote cosign alice --tx "$ACH_BODY"
step relay.submit.alice_change "$P" relay submit relayer --tx "$ACH_BODY" --witness "$(field witness)"

say ""
say "-- Bob double-votes: a SECOND fresh key kh2 and a second attestation for the same survey"
say "   (same nullifier), answering Yes. The tally must count only his LATEST key. --"
person_vote bob '{"0": "Yes"}' --new-key; BOB_KH2=$LAST_KH
say "Bob kh1=$BOB_KH1 (No) superseded by kh2=$BOB_KH2 (Yes) — same person, one nullifier."

say ""
say "-- A Sybil with no personhood: wallet 'sybil1' answers as a Keyholder WITHOUT any attestation. --"
step wallet.new.sybil1 "$P" wallet new sybil1
step wallet.fund.sybil1 "$P" wallet fund sybil1 50
SYBIL_ADDR=$(json_field "$REPO/demo/state/wallets/sybil1/wallet.json" address)
SYBIL_KH=$(json_field "$REPO/demo/state/wallets/sybil1/wallet.json" payment_key_hash)
SDIR="$RUN/sybil"; mkdir -p "$SDIR"
step sybil.response.cbor python3 "$LIB/adversary.py" plain-response --survey "$S" --kh "$SYBIL_KH" --option 0 --out "$SDIR/response.cbor"
SYBIL_IN=$(largest_utxo "$SYBIL_ADDR")
step sybil.build "$CARDANO_CLI" conway transaction build --testnet-magic "$TESTNET_MAGIC" \
  --tx-in "$SYBIL_IN" --metadata-cbor-file "$SDIR/response.cbor" --required-signer-hash "$SYBIL_KH" \
  --change-address "$SYBIL_ADDR" --out-file "$SDIR/body.json"
step sybil.sign "$CARDANO_CLI" conway transaction sign --tx-body-file "$SDIR/body.json" \
  --signing-key-file "$REPO/demo/state/wallets/sybil1/payment.skey" --testnet-magic "$TESTNET_MAGIC" --out-file "$SDIR/signed.json"
SYBIL_TX=$("$CARDANO_CLI" conway transaction txid --tx-file "$SDIR/signed.json" --output-json | python3 -c 'import json,sys;print(json.load(sys.stdin)["txhash"])')
step sybil.submit "$CARDANO_CLI" conway transaction submit --testnet-magic "$TESTNET_MAGIC" --tx-file "$SDIR/signed.json"
say "Sybil response tx $SYBIL_TX (kh $SYBIL_KH) — valid CIP-179, but no attestation binds its key."
# wait until the node and Yaci Store have it, so the tally sees it
wait_utxo "${SYBIL_TX}#0"
wait_indexed "$SYBIL_TX" >/dev/null

say ""
say "-- Regression 1: a second script withdrawal whose redeemer looks like an attestation. --"
say "A script that accepts anything (whose reward account sorts BEFORE pop_attest's by bytes, the"
say "ledger's order, but AFTER it as a bech32 string, the order of a JSON map sorted by key) gets a"
say "withdrawal whose redeemer is an attestation-shaped entry for"
say "the Sybil's key; pop_attest's withdrawal in the same transaction carries Erin's honest attestation"
say "for a second key (answer No again). The tally must map each redeemer to its reward account in the"
say "ledger's order: the fake entry must not count, Erin's new key must bind."
RG="$RUN/regress"; mkdir -p "$RG"
"$CARDANO_CLI" conway query protocol-parameters --testnet-magic "$TESTNET_MAGIC" --out-file "$RG/pp.json"
KEY_DEPOSIT=$(json_field "$RG/pp.json" stakeAddressDeposit)
POP_ATTEST_HASH=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pop_attest"]["hash"])' "$REPO/deploy/deployment.json")
step regress.rogue_script python3 "$LIB/adversary.py" rogue-script --below "$POP_ATTEST_HASH" --out "$RG/rogue.plutus"
ROGUE_ADDR=$(field reward_address)
step wallet.new.tester "$P" wallet new tester
step wallet.fund.tester "$P" wallet fund tester 100
TESTER_ADDR=$(json_field "$REPO/demo/state/wallets/tester/wallet.json" address)
TESTER_IN=$(largest_utxo "$TESTER_ADDR")
printf '\x00' >"$RG/redeemer-0.cbor"
step regress.rogue_cert "$CARDANO_CLI" conway stake-address registration-certificate --stake-script-file "$RG/rogue.plutus" \
  --key-reg-deposit-amt "$KEY_DEPOSIT" --out-file "$RG/rogue.reg.cert"
step regress.rogue_register.build "$CARDANO_CLI" conway transaction build --testnet-magic "$TESTNET_MAGIC" \
  --tx-in "$TESTER_IN" --tx-in-collateral "$TESTER_IN" --certificate-file "$RG/rogue.reg.cert" \
  --certificate-script-file "$RG/rogue.plutus" --certificate-redeemer-cbor-file "$RG/redeemer-0.cbor" \
  --change-address "$TESTER_ADDR" --out-file "$RG/rogue-reg.body"
step regress.rogue_register.sign "$CARDANO_CLI" conway transaction sign --tx-body-file "$RG/rogue-reg.body" \
  --signing-key-file "$REPO/demo/state/wallets/tester/payment.skey" --testnet-magic "$TESTNET_MAGIC" --out-file "$RG/rogue-reg.signed"
ROGUE_REG_TX=$("$CARDANO_CLI" conway transaction txid --tx-file "$RG/rogue-reg.signed" --output-json | python3 -c 'import json,sys;print(json.load(sys.stdin)["txhash"])')
step regress.rogue_register.submit "$CARDANO_CLI" conway transaction submit --testnet-magic "$TESTNET_MAGIC" --tx-file "$RG/rogue-reg.signed"
wait_utxo "${ROGUE_REG_TX}#0"
step regress.erin.prepare "$P" vote prepare erin --survey "$S" --issuer mock-nid --answers '{"0": "No"}' --new-key
ERIN_PKG=$(field package); ERIN_KH2=$(field kh)
step regress.erin.relay_build "$P" relay build relayer --package "$ERIN_PKG"
E_DIR=$(dirname "$(field tx_body)")
FAKE_NULLIFIER=$(printf '%064x' 12345)
step regress.fake_redeemer python3 "$LIB/adversary.py" fake-redeemer --package "$ERIN_PKG" --voter "$SYBIL_KH" --nullifier 12345 --out "$RG/fake-redeemer.cbor"
R2_ARGS=(); while IFS= read -r l; do R2_ARGS+=("$l"); done <"$E_DIR/build-args.txt"
step regress.two_withdrawals.build "$CARDANO_CLI" conway transaction build --testnet-magic "$TESTNET_MAGIC" "${R2_ARGS[@]}" \
  --withdrawal "$ROGUE_ADDR+0" --withdrawal-script-file "$RG/rogue.plutus" --withdrawal-redeemer-cbor-file "$RG/fake-redeemer.cbor" \
  --out-file "$RG/two-withdrawals.body"
S_TAG="${S:0:16}-${S##*#}"
ERIN_KH2_SKEY="$REPO/demo/state/holders/erin/keys/$S_TAG/$(cat "$REPO/demo/state/holders/erin/keys/$S_TAG/current")/kh.skey"
step regress.two_withdrawals.sign "$CARDANO_CLI" conway transaction sign --tx-body-file "$RG/two-withdrawals.body" \
  --signing-key-file "$REPO/demo/state/wallets/relayer/payment.skey" --signing-key-file "$ERIN_KH2_SKEY" \
  --testnet-magic "$TESTNET_MAGIC" --out-file "$RG/two-withdrawals.signed"
ROGUE_TX=$("$CARDANO_CLI" conway transaction txid --tx-file "$RG/two-withdrawals.signed" --output-json | python3 -c 'import json,sys;print(json.load(sys.stdin)["txhash"])')
step regress.two_withdrawals.submit "$CARDANO_CLI" conway transaction submit --testnet-magic "$TESTNET_MAGIC" --tx-file "$RG/two-withdrawals.signed"
wait_utxo "${ROGUE_TX}#0"
ROGUE_TX_BLOCK=$(wait_indexed "$ROGUE_TX")
say "two-withdrawal transaction $ROGUE_TX (block $ROGUE_TX_BLOCK): rogue $ROGUE_ADDR, Erin kh2=$ERIN_KH2"

say ""
say "-- Regression 2: a phase-2-invalid transaction that carries an attestation (SPEC §8 rule 1). --"
say "Dave proves a second key (answer No); the relayer's transaction carries that attestation next to"
say "Carol's (whose key does not sign, so pop_attest fails) and is submitted with is_valid = false. The"
say "node accepts it and takes the collateral; the tally must ignore it, so Dave's Yes keeps counting."
step regress.dave.prepare "$P" vote prepare dave --survey "$S" --issuer mock-nid --answers '{"0": "No"}' --new-key
DAVE_PKG=$(field package); DAVE_KH2=$(field kh)
step regress.dave.relay_build "$P" relay build relayer --package "$DAVE_PKG"
D_DIR=$(dirname "$(field tx_body)")
step regress.two_entry_redeemer python3 "$LIB/adversary.py" two-entry-redeemer --package "$DAVE_PKG" --package2 "$CAROL_PKG" \
  --out "$RG/two-entry-redeemer.cbor"
step regress.invalid.build python3 "$LIB/adversary.py" build-invalid --build-args "$D_DIR/build-args.txt" \
  --redeemer "$RG/two-entry-redeemer.cbor" --pp "$RG/pp.json" --out "$RG/invalid.body"
DAVE_KH2_SKEY="$REPO/demo/state/holders/dave/keys/$S_TAG/$(cat "$REPO/demo/state/holders/dave/keys/$S_TAG/current")/kh.skey"
step regress.invalid.sign "$CARDANO_CLI" conway transaction sign --tx-body-file "$RG/invalid.body" \
  --signing-key-file "$REPO/demo/state/wallets/relayer/payment.skey" --signing-key-file "$DAVE_KH2_SKEY" \
  --testnet-magic "$TESTNET_MAGIC" --out-file "$RG/invalid.signed"
INVALID_TX=$("$CARDANO_CLI" conway transaction txid --tx-file "$RG/invalid.signed" --output-json | python3 -c 'import json,sys;print(json.load(sys.stdin)["txhash"])')
step regress.invalid.submit "$CARDANO_CLI" conway transaction submit --testnet-magic "$TESTNET_MAGIC" --tx-file "$RG/invalid.signed"
# a phase-2-invalid transaction creates only its collateral return, at index len(outputs) = 1
wait_utxo "${INVALID_TX}#1"
INVALID_TX_BLOCK=$(wait_indexed "$INVALID_TX")
say "phase-2-invalid transaction $INVALID_TX (block $INVALID_TX_BLOCK): collateral taken, Dave kh2=$DAVE_KH2"
# the Ogmios blocks of both, as the tally reads them (test data for pop-cli's collector)
for b in "$ROGUE_TX_BLOCK" "$INVALID_TX_BLOCK"; do
  node "$G/verify/ogmios_block.mjs" "$b" --raw >"$RG/ogmios-block-$b.json" || die "capturing block $b"
done

say ""
say "-- Two forgeries that pop_attest rejects when the relayer builds them (reusing Carol's package). --"
say "(cardano-cli conway transaction build runs the ledger's Plutus evaluator with the node's"
say " protocol parameters and UTxO before anything is submitted; neither forgery reaches the node)"
# a fresh, valid (unsubmitted) relay build of Carol's package, whose arguments we then perturb
step relay.build.carol_for_attacks "$P" relay build relayer --package "$CAROL_PKG"
CA_BODY=$(field tx_body); CA_DIR=$(dirname "$CA_BODY")
RELAYER_KH=$(json_field "$REPO/demo/state/wallets/relayer/wallet.json" payment_key_hash)

say "(a) relay Carol's attestation but require a DIFFERENT signer (Carol's kh missing):"
awk -v newkh="$RELAYER_KH" 'p=="--required-signer-hash"{print newkh; p=$0; next}{print; p=$0}' "$CA_DIR/build-args.txt" >"$RUN/attack_a.args"
A_ARGS=(); while IFS= read -r l; do A_ARGS+=("$l"); done <"$RUN/attack_a.args"
step_fail "attack.wrong_signer" "pop_attest requires att.voter in required_signers (SPEC §6.2 item 3)" \
  'the script for withdrawal 0 .*failed with' \
  "$CARDANO_CLI" conway transaction build --testnet-magic "$TESTNET_MAGIC" "${A_ARGS[@]}" --out-file "$RUN/attack_a.body"
say "evaluation: $(reject_line)"

say "(b) relay Carol's attestation with a tampered nullifier (+ q): blocked by the range check:"
step attack.tamper_redeemer python3 "$LIB/adversary.py" tamper-redeemer --package "$CAROL_PKG" --bump q --out "$RUN/tampered-redeemer.cbor"
awk -v f="$RUN/tampered-redeemer.cbor" 'p=="--withdrawal-reference-tx-in-redeemer-cbor-file"{print f; p=$0; next}{print; p=$0}' "$CA_DIR/build-args.txt" >"$RUN/attack_b.args"
B_ARGS=(); while IFS= read -r l; do B_ARGS+=("$l"); done <"$RUN/attack_b.args"
step_fail "attack.tampered_nullifier" "0 <= nullifier < q fails, so no second nullifier for one credential (SPEC §2.3, §6.2 item 2)" \
  'the script for withdrawal 0 .*failed with' \
  "$CARDANO_CLI" conway transaction build --testnet-magic "$TESTNET_MAGIC" "${B_ARGS[@]}" --out-file "$RUN/attack_b.body"
say "evaluation: $(reject_line)"

banner "7. Tally: stake-weighted next to one-person-one-vote"
say "Waiting until the DRep stake distribution reflects both delegations (an epoch snapshot): the"
say "node's distribution, which the tally sums, and Yaci Store's, which it cross-checks (and which lags"
say "the epoch boundary)..."
WAIT_DREP_T0=$(now_s)
OK=""
for _ in $(seq 1 90); do
  OK=$("$CARDANO_CLI" conway query drep-stake-distribution --all-dreps --testnet-magic "$TESTNET_MAGIC" --output-json 2>/dev/null |
    python3 -c "
import json, sys, urllib.request
d = json.load(sys.stdin)
m = {k.rsplit('-', 1)[-1]: v for k, v in d.items()}
w, n = m.get('$WHALE_DREP', 0), m.get('$MINNOW_DREP', 0)
yaci = {}
for page in range(0, 50):
    items = json.load(urllib.request.urlopen('$YACI_STORE_URL/governance-state/dreps?count=100&page=%d' % page, timeout=10))
    yaci.update({x.get('drep_hash'): x.get('voting_power') for x in items})
    if len(items) < 100:
        break
yw, yn = yaci.get('$WHALE_DREP'), yaci.get('$MINNOW_DREP')
print('yes' if (w > n > 0 and (yw, yn) == (w, n)) else f'no node w={w} n={n}, yaci w={yw} n={yn}')
" 2>/dev/null || echo "no query-failed")
  case "$OK" in yes) break;; esac
  sleep 10
done
[ "$OK" = yes ] || die "the DRep stake distribution did not reflect both delegations within 15 min ($OK)"
say "drep stake distribution ready after $(python3 -c "print(f'{$(now_s)-$WAIT_DREP_T0:.0f}')")s (node and Yaci Store agree)"

step tally "$P" tally --survey "$S"
REPORT_DIR=$(dirname "$(field report)")
step tally.offline "$P" tally --offline "$REPORT_DIR"

say ""
say "Checking the expected outcome (self-verifying):"
EXPECT=ok run_logged "check.outcome" python3 "$LIB/check_report.py" "$REPORT_DIR" --sybil-kh "$SYBIL_KH" \
  --expect-person-yes 3 --expect-person-no 2 --expect-persons 5 --expect-stake-winner No \
  --invalid-tx "$INVALID_TX" --invalid-voter "$DAVE_KH2" \
  --rogue-tx "$ROGUE_TX" --fake-voter "$SYBIL_KH" --fake-nullifier "$FAKE_NULLIFIER" --honest-voter "$ERIN_KH2" \
  --small-order "$SO" --registry-policy "$REGISTRY_POLICY"
[ "$RC" -eq 0 ] || die "the tally did not match the expected one-person-one-vote outcome"
say "The stake-weighted DRep outcome (No, Whale outweighs Minnow) DISAGREES with the"
say "person-weighted outcome (Yes, 3 vs 2): the personhood signal is not the stake signal."

banner "8. Save the report and the costs"
cp "$REPORT_DIR/report.md"   "$REPO/demo/output/report.md"
cp "$REPORT_DIR/report.html" "$REPO/demo/output/report.html"
cp "$REPORT_DIR/report.json" "$REPO/demo/output/report.json"
cp -R "$REPORT_DIR" "$RUN/report"
say "report.md / report.html / report.json -> demo/output/"

say ""
say "Per-transaction cost of the attested vote transactions (fee, size, pop_attest execution units):"
python3 "$LIB/tx_costs.py" "$REPO/demo/state/tx" >"$RUN/costs.tsv" 2>>"$LOG" || true
cp -f "$RUN/costs.tsv" "$REPO/demo/output/costs.tsv" 2>/dev/null || true
{
  printf '  %-17s %-13s %-6s %s\n' "tx (UTC)" "fee(lovelace)" "bytes" "pop_attest CPU steps / memory"
  awk -F'\t' '/withdrawing reward/ {
    steps=$5; sub(/.*"steps":/,"",steps); sub(/[^0-9].*/,"",steps);
    mem=$5;   sub(/.*"memory":/,"",mem);  sub(/[^0-9].*/,"",mem);
    printf "  %-17s %-13s %-6s %s / %s\n", substr($1,1,15), $3, $4, steps, mem }' "$RUN/costs.tsv"
} | tee -a "$LOG" || true

banner "9. Stop the devnet"
emit "stopping the devnet"
stop_devnet
rm -f "$RUN/.started"

DEMO_SECS=$(python3 -c "print(f'{$(now_s)-$DEMO_T0:.0f}')")
cp -f "$LOG" "$REPO/demo/output/transcript.log"
banner "DONE in ${DEMO_SECS}s"
say "transcript : demo/output/transcript.log (archive: $RUN/transcript.log)"
say "report     : demo/output/report.{md,html,json}"
say "step times : $RUN/steps.tsv ; costs: demo/output/costs.tsv"
say "uptime     : $(uptime)"
