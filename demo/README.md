# End-to-end demo: personhood-weighted CIP-179 signalling

`run-demo.sh` is the TRL3 demonstrator of the IOR memo "Proof of Personhood for Cardano
Governance": a **one-person-one-vote** governance signal that runs **alongside** the
stake-weighted DRep vote on an Info action, with no ledger change. It drives the whole protocol of
[`docs/SPEC.md`](../docs/SPEC.md) (v1.2) on a fresh local Conway devnet (protocol version 11, as
mainnet) using the `pop` tool ([`crates/pop-cli`](../crates/pop-cli)), the Aiken validators
([`onchain/`](../onchain)) and the Yaci DevKit devnet ([`devnet/`](../devnet)).

The headline is that the two signals **disagree**: a single whale DRep outvotes everyone by stake
(result **No**), while counting one response per person gives the opposite (result **Yes**, 3 to 2).

## How to run

```sh
cd <repository root>
demo/run-demo.sh
```

Requirements: the toolchain the repository already uses — Rust (for `cargo build --release -p
pop-cli`), the devnet's `cardano-cli` 11.0.0.0, Aiken v1.1.24 at `~/.aiken/bin/aiken`, Python 3,
`curl`, Node.js ≥ 22 (the script captures the regression blocks with
`devnet/verify/ogmios_block.mjs`, which needs Node's global `WebSocket`), and the Yaci DevKit
installed under `devnet/` (natively on macOS on Apple silicon with Rosetta 2, or on Linux x86_64
with glibc ≥ 2.34; on other platforms, in the Docker image of
[Getting started, "Docker"](../docs/GETTING-STARTED.md#docker), whose `demo` command runs this script; see
[`devnet/README.md`](../devnet/README.md); run `devnet/install.sh` once). The Groth16 keys
`artifacts/keys/attest.pk` (72 MB) and `attest.vk` must be present: the script checks both before
it writes anything or touches the devnet, and stops if either is missing. `pop setup` then keeps
them (the verifying key must stay stable), so the demo never regenerates them. (The check was added
on 2026-10-03. When both keys exist it does nothing else: the runs `run-20261003T091424Z`,
`run-20261003T091956Z` and `run-20261003T101918Z` passed it, and `pop setup` kept circuit id
`36de50bc…211c`. A copy of the
script in a scratch directory, with `attest.vk` present and `attest.pk` missing, stopped at it
with exit 1 and created nothing.) Both keys are part of the repository (`attest.pk` is 72 MB);
`(cd artifacts/keys && shasum -a 256 -c SHA256SUMS)` (on Linux also `sha256sum -c SHA256SUMS`)
checks the four key files against their SHA-256 sums, and `pop setup --check-pk` checks that the
proving key belongs to `attest.vk`.

The script is self-contained and idempotent: it stops this checkout's devnet if one is running (not
another checkout's), starts a **fresh** one,
resets `demo/state/`, runs the whole scenario, writes the report, and **leaves the devnet stopped**
(even on failure, via an exit trap). It is self-verifying (`lib/check_report.py`): the run fails
unless the personhood tally is Yes 3 / No 2 over 5 persons with the Sybil excluded and every
double vote counted once; the stake-weighted totals come from the node's DRep stake distribution with both DReps in
it, Yaci Store agrees with the node, both totals are positive and No wins strictly (a tie or two
zero totals is a failure); every label-17 value was verified against its transaction's
auxiliary-data hash; the two regression transactions are handled as SPEC §8 requires; the report
has `report_version` 3, states the registry-entry rule of SPEC §8 rule 5, and finds that every
listed entry's datum passes the Register rules of SPEC §6.1; the adversary's two Register
transactions for issuer keys of small order were refused by `issuer_registry`'s minting purpose,
the control built the same way passed the evaluator, and the registry address holds no entry
with `ipk_x = 0` afterwards; and the two outcomes differ. Since `run-20261003T101918Z` the step
`small_order.replay` also fails the run unless, on each refused script context, the deployed
`issuer_registry` fails and the same script built without the small-order line succeeds
(`lib/small_order_replay.py`, below). Every expected refusal must fail with
its own message (a crash or a broken argument list does not count), and the stake-snapshot wait
fails the run if the snapshot does not arrive.

It writes `demo/output/` and, through `pop`, `demo/state/` and `deploy/`; it also rebuilds the
workspace `target/` (`cargo build --release -p pop-cli`) and starts and stops the devnet
(`devnet/.home/`, `devnet/logs/`). Python writes no bytecode (`PYTHONDONTWRITEBYTECODE=1`; the
imports of `onchain/scripts/plutus_data.py` and `h2c_ref.py` by `lib/adversary.py` would otherwise
leave `onchain/scripts/__pycache__/`). No source file under `onchain/`, `crates/` or `zkbk` is
modified.

### Files

| path | what |
|---|---|
| `run-demo.sh` | the demonstration (bash, `set -euo pipefail`, narrated section headers) |
| `fixtures/pilot-survey.json` | the survey spec: single-choice "Should Cardano fund a personhood pilot?" `[Yes, No, Abstain]`, roles DRep + Keyholder, personhood policy (key 9) anchoring the issuer |
| `lib/adversary.py` | the misbehaving-client pieces `pop` does not do: a bare CIP-179 response with no attestation (a Sybil); a `pop_attest` redeemer with the nullifier bumped (a forgery); an attestation-shaped redeemer for another script, an always-succeeding script ordered against `pop_attest`'s hash, a two-entry redeemer, and a vote transaction rebuilt with `build-raw --script-invalid` (the regression transactions); and `register-entry`, the datum, redeemer and `cardano-cli` arguments of an `issuer_registry` Register for an issuer key of small order or a prime-order control (`H(ipk)` and its hint from `onchain/scripts/h2c_ref.py`; datum and redeemer as detailed-schema JSON, which cardano-cli hashes like the CBOR encoding; the Register datum rules evaluated in Python before anything is written). Self-checks every re-encoding against the honest package byte for byte, and its response encoder matches the devnet's verified CBOR helper |
| `lib/check_report.py` | reads the tally report and asserts the expected outcome (self-verifying; see above), including the SPEC v1.2 report properties and, from the run's `small-order/` directory, the refusals of the adversary step |
| `lib/small_order_replay.py` | run by the demo right after the adversary step (step `small_order.replay`, since `run-20261003T101918Z`), and on recorded runs: replays the refused small-order Register transactions offline, on the script context that cardano-cli printed, with the deployed `issuer_registry` and with a build of it in which only the small-order line is deleted ([below](#issuer-keys-of-small-order-the-adversary-step)) |
| `lib/tx_costs.py` | fee, size and execution units of each signed transaction, read offline with `cardano-cli debug transaction view` |
| `lib/phase_times.py` | not run by the demo: the phase timings, step counts, proof times and load of recorded runs (the [Timing](#timing) table) |
| `lib/cost_effects.py` | not run by the demo. `table`: the vote-cost table of all recorded runs (`H(ctx)` counter, skip sizes and sign bit, reference-input order) and its residuals against the cost formula below; `measure`: the three either-or cost effects, measured on the compiled `pop_attest` with `aiken uplc eval` |
| `output/` | the recorded runs (not git-ignored: the documents cite them; no key material): `report.{md,html,json}`, `transcript.log`, `costs.tsv`, and a timestamped `run-<UTC>/` archive of every run with `transcript.log`, `steps.tsv`, `costs.tsv`, `report/` (the tally's inputs and outputs, for `pop tally --offline`), the attack artifacts, `sybil/`, `regress/` (the regression transactions and their Ogmios blocks) and, since `run-20261003T091424Z`, `small-order/` (per key: `key.json` with the rule evaluation, the datum and redeemer, `build-args.txt`, the build's exit status and stderr; the control's unsigned body; the registry address's UTxOs afterwards) |
| `state/` | wallets, issuers, holders, credentials, packages, surveys and transactions of the last run (git-ignored; secret keys, mode 0600; tied to that run's chain) |

## What it shows (the scenario)

0. **Fresh devnet, keys, scripts.** `devnet/start.sh`; `cargo build --release -p pop-cli`;
   `pop setup` (keeps the stable Groth16 keys, circuit id `36de50bc…211c`); `pop onchain build`
   (the SPEC v1.2 scripts, checked against the published blueprint `onchain/plutus.json` and
   `cardano-cli`: `issuer_registry` `f5106ba8…a911`, 4,205 bytes, and `pop_attest` applied to that
   registry and the verifying key, `af3a1581…5edb`, 4,926 bytes); `pop deploy` (publishes the two
   scripts as reference scripts and registers `pop_attest`'s reward account through its `publish`
   handler).
1. **The issuer** "Mock National ID Authority" (`mock-nid`): a zkbk Schnorr/Jubjub key whose PAV
   oracle certifies at most one PRF key per real-world identifier. It registers an on-chain
   `issuer_registry` entry; at registration the script checks that `ipk` is a Jubjub point not of
   small order and that the datum's `prf_base` is `H(ipk)`, from a hint (SPEC v1.2 §6.1). The
   tally checks the listed entry's datum against the same rules again (SPEC §8 rule 5).
   **An adversary** (wallet `squatter`, 20 ADA) then tries to register the two issuer keys of small
   order with `x = 0`: the identity `(0, 1)` and `(0, q − 1)` of order 2. The circuit binds the
   issuer key only through `ipk_x` and forces the key into the prime-order subgroup, where `x = 0`
   is the identity, under which anyone can sign; an entry with either key would let anyone forge
   credentials for any number of nullifiers (SPEC §6.1). Each Register transaction is correct in
   every other respect: the true `H(ipk)` with a valid hint, datum integers in `[0, q)`, a 28-byte
   admin that signs, the one-shot NFT named after the spent seed UTxO, and a registry output that
   holds only that NFT, with the inline datum. `lib/adversary.py register-entry` writes the files
   and `cardano-cli` builds the transaction, because `pop` cannot: pop-core refuses such keys before
   building. `cardano-cli conway transaction build` **refuses both**: the ledger's evaluator runs
   `issuer_registry`'s minting purpose and the script fails (the error is shown). The control, the
   same construction from the same seed with a key of prime order, passes the evaluator and is not
   submitted. The demo then replays the two refused script contexts offline (step
   `small_order.replay`): the deployed `issuer_registry` fails on both, and the same script built
   without the small-order line accepts both. The evidence that the small-order rule refused them
   is [below](#issuer-keys-of-small-order-the-adversary-step).
2. **Six persons and a Sybil issuance.** Alice, Bob, Carol, Dave, Erin (adults) and Frank (underage,
   born 2012-01-01) get credentials (issuance is off-chain: Schnorr proofs of knowledge of `K` and
   of the holder key). Then **Mallory** requests a second credential under Alice's national id
   (`NID-001`) with a fresh key `K`; the issuer **refuses** it (PAV: one PRF key per identifier — a
   different `P_U` for a known id is not a renewal). The refusal is shown.
3. **Two DReps** register and self-delegate: **Whale** (9,000 ADA) and **Minnow** (300 ADA).
4. **The survey and the Info action.** The owner creates the CIP-179 v5 survey with `eligible_roles`
   DRep (0) and Keyholder (4) and the optional key 9 `personhood_policy` anchoring the issuer's
   registry entry; then an Info action whose CIP-108 anchor links the survey. `pop` checks
   `end_epoch = proposal epoch + govActionLifetime = expiresAfter`.
5. **The DReps vote** on the Info action in the ledger — **Whale No, Minnow Yes** — and each answers
   the survey as a DRep (role 0) in the same transaction (mechanism B binding + mechanism A).
6. **Persons vote through a relayer** (`vote prepare` → `relay build` → `vote cosign` →
   `relay submit`; `cardano-cli transaction build` runs `pop_attest` with the ledger's evaluator
   before the relayer pays, `vote cosign` checks what the body carries and that it expires within
   the TTL, and the node runs `pop_attest` again on submission):
   - Alice **Yes**, Bob **No**, Carol **Yes**, Dave **Yes**, Erin **No**;
   - **Frank's** `vote prepare` **fails** cleanly — he is not an adult on the voting day, so the
     circuit is unsatisfiable (the error is shown; this is refused in ~0.2 s, before any proof);
   - **Alice changes her vote to No** — a plain Keyholder response by her existing key `kh`, with no
     new proof (the key is already bound to her nullifier);
   - **Bob double-votes** — a second fresh key `kh2` and a second attestation for the same survey,
     answering **Yes**. Both of Bob's keys carry the **same nullifier** (same person);
   - a **Sybil** (`sybil1`) answers as a Keyholder **without any attestation** (a plain CIP-179 v5
     transaction built with `cardano-cli`);
   - **regression 1, two script withdrawals**: a transaction (valid, on chain) withdraws from
     `pop_attest`, whose redeemer is Erin's honest attestation for a second key (answering No
     again), and from a script that accepts anything, whose redeemer is an attestation-shaped entry
     for the Sybil's key with nullifier 12345. That script's reward account sorts before
     `pop_attest`'s by bytes (the ledger's order of redeemer indices) but after it as a bech32
     string (the order in which a JSON map sorted by key, such as `serde_json`'s default, lists
     Ogmios' withdrawals), so only a tally that maps redeemers in the ledger's order attributes
     them correctly: Erin's new key must bind, the fake entry must not appear;
   - **regression 2, a phase-2-invalid transaction**: Dave proves a second key (answering No); the
     relayer's transaction carries it next to Carol's entry, whose key does not sign, so
     `pop_attest` fails; submitted with `is_valid = false` (`build-raw --script-invalid`), the node
     accepts it and takes the collateral, and the tally must ignore it (SPEC §8 rule 1), so Dave's
     Yes keeps counting;
   - two forgeries are **rejected by `pop_attest` when the relayer builds them** (the evaluator's
     error is shown; `cardano-cli conway transaction build` runs the ledger's Plutus evaluator
     in-process with the node's protocol parameters and UTxO, so no transaction is submitted and no
     collateral is spent), both reusing Carol's attestation package: **(a)** relayed with a
     *different required signer* (Carol's `kh` missing), rejected because `pop_attest` requires
     `voter ∈ required_signers` (SPEC §6.2 item 3); **(b)** with a *tampered nullifier* (`+ q`),
     rejected by the range check `0 ≤ nullifier < q` (SPEC §2.3, §6.2 item 2) — the defence that
     stops a second nullifier for one credential. (Submitting such a transaction to the node
     instead fails with `ValidationTagMismatch`; a review submitted the `+ q` forgery and observed
     that.)
7. **The tally** (`pop tally`), with the CIP-179 and personhood parts reproduced offline
   (`pop tally --offline`): the stake-weighted DRep result of the Info action, the CIP-179
   per-role results, and the personhood one-person-one-vote result, with exclusions and their
   reasons.
8. **The report** is copied to `demo/output/report.{md,html,json}` with the transcript.
9. **The devnet is stopped.**

## Expected output

The one-person-one-vote tally (the latest attestation binds each nullifier's key; one counted
Keyholder response per key):

| person | key counted | answer |
|---|---|---|
| Alice | `kh₁` | **No** (changed from Yes) |
| Bob | `kh₂` (latest; `kh₁`'s "No" superseded) | **Yes** |
| Carol | `kh` | **Yes** |
| Dave | `kh₁` (`kh₂` was attested only in the phase-2-invalid transaction, which is ignored) | **Yes** |
| Erin | `kh₂` (latest, from the two-withdrawal transaction; `kh₁` superseded) | **No** |

**Personhood result: Yes 3 / No 2** over **5 persons** (5 counted responses). The **Sybil is
excluded** ("not attested"; the attestation-shaped entry for its key on the always-succeeding
script's withdrawal is not an attestation, and does not even appear in the attestation audit);
Bob's and Erin's first keys are excluded ("attestation superseded"), so each counts once; the
phase-2-invalid transaction is listed under the ignored transactions and both of its attestation
entries are ignored (`transaction_invalid`). Frank never produces an attestation.

The report applies the SPEC v1.2 rules (`report_version` 3). The one listed registry entry is
authorized by its issuer key, and its datum passes the Register rules of SPEC §6.1. In
`report.json`, `personhood.per_issuer[0]` has `authorization: "authorized"` and
`datum_check: "passes"`. The Markdown and HTML reports state the rule (rule 17) but have no
datum-check column. If a listed entry broke SPEC §6.1, for example with an issuer key of small
order, the personhood tally would not apply at all: the report would say "unaccepted deployment:
registry entry violates SPEC §6.1" and count nothing. Under the v1.1 rules such an entry counted;
one with `ipk_x = 0` was only flagged with a warning. Since `run-20261003T091424Z`,
`lib/check_report.py` asserts these properties: `report_version` 3, a rule in the report's
`rules` that begins "registry entries and SPEC §6.1" and names the small-order and `prf_base`
rules and the "unaccepted deployment" outcome, and `datum_check` "passes" for every listed entry.
It fails on the recorded v1.1 report of `run-20261003T051030Z` (version 2, no such rule, no datum
check) and on copies of a v1.2 report with any one of the three changed.

### Issuer keys of small order (the adversary step)

In the three runs with this step (`run-20261003T091424Z`, `run-20261003T091956Z`,
`run-20261003T101918Z`), both Register transactions were refused at build, and the control
passed:

| key | Register rules that fail (Python, `key.json`) | `cardano-cli conway transaction build` |
|---|---|---|
| `(0, 1)`, the identity | only "ipk not of small order" | exit 1: "the script for policyId 0 (in ascending order of the PolicyIds) failed with", script hash `f5106ba8…a911`, `ScriptInfo: MintingScript f5106ba8…a911` |
| `(0, q − 1)`, order 2 | only "ipk not of small order" | the same |
| the control, `[k]·G` of order `ℓ` | none | exit 0; `issuer_registry` evaluated at 140,158,506 CPU / 365,196 memory, estimated fee 317,350 lovelace; not submitted |

Afterwards the registry address held one UTxO, the honest entry. The evidence that the small-order
rule, and no other, refused the two transactions:

* **The construction is sound.** The three transactions spend the same seed and mint the same
  NFT. Their `build-args.txt` differ only in the datum and redeemer files and the output's
  minimum ADA (`check_report.py` compares them), and the control passed the ledger's evaluator.
  The datum fields that differ are `ipk_x`, `ipk_y` and `prf_base`, and the redeemer's `prf_hint`.
* **Only one datum rule fails.** `adversary.py` evaluates the Register datum rules in the order
  of `register_ok` (`onchain/lib/pop/registry.ak`) with `h2c_ref.py`: for both keys the integers
  are in range, the admin is 28 bytes and signs, the key is on the curve and the hint verifies to
  the datum's `prf_base`; only "ipk not of small order" fails. (`H(T_IPK ‖ LE32(0))` has hint
  counter 0, so both keys share one `prf_base` and one hint.)
* **The script agrees, on the devnet's own transaction.** For a refused build, cardano-cli prints
  the failing script and its argument, the transaction's complete script context.
  `lib/small_order_replay.py` evaluates that context with `aiken uplc eval`. The deployed
  `issuer_registry` (the printed script equals the blueprint's) fails after 65,345,213 CPU /
  190,488 memory for `(0, 1)` and 65,399,516 / 190,494 for `(0, q − 1)`. These are the exact costs
  of `onchain/scripts/eval_ctx.py`'s identity and order-2 Register scenarios
  (`onchain/COSTS.md` §1.3). The Aiken test `small_order_cases_fail_only_that_check` shows that
  those scenarios break no other datum rule. The same context is accepted (118,201,966 and
  118,256,269 CPU) by `issuer_registry` built from a copy of `onchain/` in which only the line
  `not_small_order(datum.ipk_x, datum.ipk_y),` is deleted. That build is byte-identical to the
  SPEC v1.1 registry (`816ba101…`, 4,080 bytes), and an unmodified copy rebuilt the same way
  reproduces the deployed script byte for byte. Since `run-20261003T101918Z` the demo runs this
  replay on its own run directory (step `small_order.replay`, 2.5 s in that run, with the same
  four results); before, it was run by hand on the recorded runs.
* **The control's cost fits the cost terms.** The control key's `H(ipk)` has counter 2 (two skips
  with 5-word dividends) and sign bit 1. pop-core's vector issuer, whose Register `eval_ctx.py`
  evaluates at 140,314,555 / 365,697, has the same counter and skips and sign bit 0. The
  difference, 156,049 CPU / 501 memory, is the sign-bit term of the vote cost formula below. The
  two keys differ in more than the bit, so this is a consistency check, not a measurement of the
  term.

Commands, all on 2026-10-03 after the runs (no devnet needed):
`python3 demo/lib/small_order_replay.py demo/output/run-20261003T091424Z demo/output/run-20261003T091956Z`
(09:26:25Z, `uptime` load averages 4.42 7.73 7.34, 1.3 s), then `python3 scripts/eval_ctx.py` in
`onchain/` (09:26:36Z, load 4.28; every scenario as expected, the Register rows unchanged) and
`python3 scripts/mutation_check.py M36 M37` (2.5 s; both mutants killed: without the call, the 8
small-order Register tests no longer fail). Before the recorded runs, a probe of the step on a
scratch state and a devnet started for it alone (09:10Z) gave the same refusals and replay
results; it is not one of the recorded runs, and its files were deleted. The replay of the two
runs gave the same results again at 10:17:50Z (load 14.96, 2.4 s), after the `license` line had
been removed from `onchain/aiken.toml`, which changed only the preamble of `onchain/plutus.json`
(the compiled scripts and their hashes are unchanged).

**Stake-weighted DRep result** (every run since the review fixes: the three SPEC v1.1 runs and the
five SPEC v1.2 runs): Whale **No** 8,995.616550 ADA vs Minnow **Yes** 295.616902 ADA → **No**. These
figures are the node's DRep stake distribution, which the tally sums; Yaci Store, the cross-check,
agrees. The ~9,000 / ~300 ADA are the self-delegated stakes less the 2 ADA stake-key deposit, the
2 ADA DRep deposit and the fees of the registration and vote transactions:
9,000 − 4 − 0.194233 − 0.189217 = 8,995.616550 and 300 − 4 − 0.194057 − 0.189041 = 295.616902. The
fees come from `output/costs.tsv`. The vote fees are 176 lovelace higher than before the review
fixes because a DRep vote that carries a survey response now has an upper validity bound (4 more
bytes).

CIP-179 per-role (before the personhood dedup): Keyholder Yes 4 / No 4 (the five persons' latest
responses *plus* the Sybil's Yes, Bob's first No and Erin's first No; Dave's second key answered in
the phase-2-invalid transaction, which counts for nothing); DRep Yes 1 / No 1.

So the **stake-weighted outcome (No) and the person-weighted outcome (Yes) disagree** — the point of
the demonstrator. The script states this and fails if the two ever coincide.

Both outcomes are read the same way, by `lib/check_report.py`: of Yes and No, the strictly larger
count (or stake) wins; a tie, or two zeros, is not an outcome and fails the run. Abstain counts are
reported but do not enter the comparison, and there is no quorum. The tally is **provisional**: it
is taken in epoch 4, while the survey and its Info action run to `end_epoch` 9 (the proposal epoch
plus `govActionLifetime`, 6 epochs on the devnet as on mainnet), so the report's status is
*Provisional* and responses could still arrive. A *Final* report needs a tally after `end_epoch`,
which the demo does not wait for (25–30 more minutes with the devnet's 5-minute epochs); the
`pop` verification run of `crates/pop-cli/README.md` (before the review fixes) produced one.

### Vote-transaction cost (execution units of the submitted transactions)

Each attested vote is a single-attestation `pop_attest` withdrawal. Fees and sizes are read from
the signed transactions. The execution units are the ones `cardano-cli transaction build` evaluated
and wrote into them (`lib/tx_costs.py`, `output/run-<UTC>/costs.tsv`). The `H(ctx)` counter,
root-sign bit (`greatest`, SPEC §2.2) and skipped candidates of each survey were recomputed with
`onchain/scripts/h2c_ref.py` (`make_hint(ctx_bytes(…, 0))`); "4-word skips" counts the skipped
counters whose skip check divides a 4-word number (see below). A vote has two reference inputs,
which the ledger orders by transaction id: the issuer's registry UTxO and the UTxO that holds
`pop_attest` as a reference script. "First reference input" says which of the two comes first.

| run (survey) | SPEC | `H(ctx)` counter | 4-word skips | sign bit | first reference input | fee (lovelace) | size (B) | `pop_attest` CPU steps | memory |
|---|---|---|---|---|---|---|---|---|---|
| `run-20261003T032020Z` (`d1f036be…`) | v1.1 | 2 | 1 | 1 | registry | 547,629 | 1,435 | 3,067,439,982 | 433,889 |
| `run-20261003T032810Z` (`77cd9ea2…`) | v1.1 | 1 | 0 | 1 | registry | 544,260 | 1,400 | 3,057,890,830 | 414,119 |
| `run-20261003T034846Z` (`95ff3aa7…`, a review run) | v1.1 | 0 | 0 | 0 | script | 541,989 | 1,364 | 3,052,573,167 | 408,862 |
| `run-20261003T045204Z` (`2c3ae0fd…`, after the review fixes) | v1.1 | 0 | 0 | 1 | registry | 540,846 | 1,364 | 3,048,335,609 | 394,349 |
| `run-20261003T050145Z` (`d1fa6462…`, after the review fixes) | v1.1 | 0 | 0 | 0 | script | 541,989 | 1,364 | 3,052,573,167 | 408,862 |
| `run-20261003T051030Z` (`0f1749fa…`, after the review fixes) | v1.1 | 3 | 3 | 0 | registry | 551,038 | 1,470 | 3,077,139,114 | 454,160 |
| `run-20261003T072736Z` (`476a4361…`) | **v1.2** | 0 | 0 | 0 | registry | 540,887 | 1,364 | 3,048,491,658 | 394,850 |
| `run-20261003T073841Z` (`b8656b87…`) | **v1.2** | 3 | 2 | 0 | registry | 551,039 | 1,470 | 3,077,145,183 | 454,160 |
| `run-20261003T091424Z` (`6a995a43…`, with the small-order step) | **v1.2** | 0 | 0 | 1 | script | 541,949 | 1,364 | 3,052,417,118 | 408,361 |
| `run-20261003T091956Z` (`29044e06…`) | **v1.2** | 0 | 0 | 0 | registry | 540,887 | 1,364 | 3,048,491,658 | 394,850 |
| `run-20261003T101918Z` (`42f0efb0…`, the last run) | **v1.2** | 2 | 0 | 0 | script | 548,773 | 1,435 | 3,071,683,609 | 448,402 |

The v1.1 runs used `issuer_registry` `816ba101…` and `pop_attest` `9c5d74e9…`. The v1.2 runs used
`f5106ba8…` and `af3a1581…`. The code of `pop_attest` is the same in both (template `5fa529d3…`);
only its `registry_policy` parameter differs. In `101918Z`, `pop onchain build` reported the
on-chain sources hash `f53d97c4…` instead of the `da7da217…` of the other v1.2 runs, because
`onchain/aiken.toml` had lost its `license` line and got a new description; recomputing the hash
with the previous `aiken.toml` gives `da7da217…` again, and the compiled scripts are the same.
After the recorded runs `onchain/aiken.toml` changed again (its `license`, now `Apache-2.0`, and its
`[repository]` section), so `pop onchain build` now reports the sources hash `6f6a75fe…`; the
compiled scripts and their hashes are unchanged (`f5106ba8…`, and `af3a1581…` once applied).

All six attested votes within a run cost the same: the Groth16 proof has a constant size and the
public inputs have a fixed structure. Between runs, four properties of the run explain the cost
exactly. Every row is 3,048,335,609 CPU and 394,349 memory, plus:

- 9,555,221 CPU, 19,770 memory and 35–36 bytes per skipped `H(ctx)` counter (from the devnet rows
  `032810Z` and `045204Z`: counters 1 and 0 at the same bit and order);
- minus 6,069 CPU (and no memory) for each skipped counter whose skip check divides a 4-word
  instead of a 5-word number. The check (`skip_ok` in `onchain/lib/pop/h2c.ak`) ends with
  `non_residue * (yy - 1) % q`, whose dividend `7·((y_c² mod q) − 1)` is below 2²⁵⁶, i.e. fits in
  four 64-bit words, for about 31 % of the skipped candidates `y_c` (599 of the 1,944 skips of the
  2,000 inputs of pop-core's `counter_statistics`; 2²⁵⁶/(7q) ≈ 0.315). Plutus prices `modInteger`
  by operand size: with the 4-word divisor `q`, the mainnet PlutusV3 cost model charges 161,159 CPU
  for a 4-word and 167,228 CPU for a 5-word dividend, and its memory cost depends on the divisor
  only;
- 156,049 CPU and 501 memory when the sign bit is 0 (measured; the operation that causes it was
  not traced);
- 4,081,509 CPU and 14,012 memory when the reference-script UTxO comes first, because
  `find_issuer` then examines it before it reaches the registry UTxO.

`lib/cost_effects.py table` prints this table and each row's residual against the formula; all
eleven residuals are 0 (printed again on 2026-10-03 at 10:25Z). The formula was derived from the
first eight rows and the measurements below, and the last three rows are out of sample: they came
from the three runs made after it was written (table first printed on 2026-10-03 at 09:25Z).
`091424Z` is the first devnet run in which the reference-script UTxO comes first with sign bit 1
(in `034846Z` and `050145Z` the bit was 0), so its residual of 0 checks that the reference-order
and sign-bit terms add. `091956Z` has the properties of `072736Z` and cost exactly the same.
`101918Z` is the first devnet run with two skipped counters whose skip checks both divide 5-word
numbers, and it combines them with sign bit 0 and the reference-script UTxO first; its residual
of 0 checks the per-counter term at counter 2 together with the other two. The 4-word term was
not tested again. (An earlier version of this section used 9,549,152 CPU per skipped counter,
derived from `051030Z`, whose three skips all have 4-word dividends. That formula left 6,069 CPU,
unexplained at the time, in the three runs with one 5-word skip: `032020Z`, `032810Z` and
`073841Z`.) The three either-or effects were measured with the compiled `pop_attest` under
`aiken uplc eval` (`lib/cost_effects.py measure`: 15 evaluations in 0.9 s on 2026-10-03 at
08:33Z, `uptime` load averages 5.81 5.90 5.94), on script contexts that differ only in that
property:

- reference-input order: pop-core's real attestation, evaluated with both orders;
- sign bit: verifying proofs under the test-only simulated key of
  `onchain/vectors/sim_attest.json` (known trapdoor), for six synthetic surveys with counter 0, three
  for each bit. Each group cost exactly what `run-20261003T072736Z` (bit 0) and
  `run-20261003T045204Z` (bit 1) cost on the devnet;
- skip size: the same key, six synthetic surveys with counter 1 and sign bit 1, three with a 4-word
  and three with a 5-word skip dividend: 3,057,884,761 and 3,057,890,830 CPU, 414,119 memory each.
  The second is what `run-20261003T032810Z` cost on the devnet.

The same formula gives the 3,067,433,913 CPU of `onchain/COSTS.md` §1.1 for pop-core's attestation
(counter 2 with two 4-word skips, bit 1, one reference input). A vote uses 30.5–30.8 % of the
mainnet per-transaction CPU limit (10×10⁹), which agrees with `onchain/COSTS.md`. A vote change,
which carries no attestation, cost 185,785 lovelace for 490 bytes in all five v1.2 runs.

**Issuer registration and deployment under v1.2.** SPEC v1.2 changed only `issuer_registry`. In
three of the five v1.2 runs (`072736Z`, `073841Z`, `091424Z`) the issuer key's `H(ipk)` had
counter 0 and sign bit 1. Register then cost 121,434,526 CPU and 327,862 memory (fee 311,646
lovelace, 1,183 bytes). That is exactly the v1.2 figure in `onchain/COSTS.md` §1.3 for its fixture
issuer, which also has counter 0 and bit 1. It is 3,083,647 CPU and 8,826 memory more than the
v1.1 Register of such a key (118,350,879 CPU in COSTS.md); that difference is the small-order
check. In `091956Z` the key's `H(ipk)` had counter 0 and sign bit 0, and Register cost 121,590,575
CPU and 328,363 memory (fee 311,686 lovelace, 1,183 bytes). The counter-0 registrations of the
v1.1 runs cost 118,506,928 CPU because their keys also had sign bit 0. Both are the same +156,049
CPU and +501 memory as for `H(ctx)` (counters and bits recomputed with `h2c_ref.py` from the
`ipk_x` in each transcript). In `101918Z` the key's `H(ipk)` had counter 1, with one skip whose
check divides a 4-word number, and sign bit 1; Register cost 130,790,447 CPU and 346,529 memory
(fee 314,981 lovelace, 1,219 bytes). That is 121,434,526 + 9,361,990 − 6,069 CPU and 327,862 +
18,667 memory: the control's two 5-word skips cost 2 × 9,361,990 CPU and 2 × 18,667 memory over
a counter-0 Register with the same bit (140,158,506 − 121,434,526 and 365,196 − 327,862), and a
4-word dividend saves 6,069 CPU, as for `H(ctx)`. Like the sign-bit comparison above, this is a
consistency check of the cost terms, not a separate measurement. Publishing the two reference
scripts cost 575,845 lovelace for 9,456 bytes in all five v1.2 runs (v1.1: 570,345 for 9,331),
because the v1.2 registry script is 4,205 bytes, 125 more than in v1.1.

## Timing

The three runs with the small-order step took **324 s** (`run-20261003T091424Z`), **319 s**
(`run-20261003T091956Z`) and **323 s** (`run-20261003T101918Z`) end to end. The first two ran 124
steps; `101918Z`, the first with the replay step, ran 125. Each had 6 expected refusals and 0
unexpected results. The two SPEC v1.2 runs before them, without the step's 8 steps and 2
refusals, took **323 s** (`run-20261003T072736Z`) and **321 s** (`run-20261003T073841Z`), each
with 116 steps, 4 of them expected refusals, and 0 unexpected results. All five ran the release
binary with SHA-256 `5adfd7bf…b895` (in `101918Z` the build step recompiled pop-core and pop-cli
after a comment changed in a pop-core test module, and the binary came out byte-identical) on this
machine: macOS arm64, Apple M4, 10 cores, shared with other jobs. `uptime` was recorded at the
start and end of each run:

| run | 1-minute load at start | at end | range over the steps |
|---|---|---|---|
| `run-20261003T072736Z` | 3.78 | 4.38 | 3.8–14.0 |
| `run-20261003T073841Z` | 2.99 | 5.44 | 3.0–13.5 |
| `run-20261003T091424Z` | 6.47 | 7.56 | 6.3–17.5 |
| `run-20261003T091956Z` | 7.16 | 6.17 | 6.0–16.5 |
| `run-20261003T101918Z` | 14.07 | 24.66 | 14.1–31.6 |

The transcript records the load at every step. The phase boundaries below come from the step
timestamps of `transcript.log`, which have 1 s resolution (`lib/phase_times.py
output/run-<UTC>`; the small-order phase exists only in the last three runs):

| phase | `072736Z` | `073841Z` | `091424Z` | `091956Z` | `101918Z` |
|---|---|---|---|---|---|
| fresh devnet start (step; `start.sh` reported ready after 34, 33, 33, 38 and 48 s) | 35.2 s | 33.1 s | 33.5 s | 38.3 s | 48.9 s |
| `cargo build --release -p pop-cli` (warm; in `101918Z` it recompiled pop-core and pop-cli) | 0.4 s | 0.4 s | 0.3 s | 0.3 s | 33.1 s |
| setup / onchain build / funder wallet / deploy | 8 s | 7 s | 10 s | 8 s | 10 s |
| issuer registration | 4 s | 5 s | 5 s | 4 s | 6 s |
| small-order Registers refused at build + control (wallet, funding, 3 builds; the replay in `101918Z`) | — | — | 7 s | 5 s | 11 s |
| 6 credentials + Mallory refusal (issuance is off-chain) | 4 s | 5 s | 5 s | 4 s | 6 s |
| wallets, 2 DRep registrations, survey, Info action | 22 s | 24 s | 23 s | 24 s | 30 s |
| 2 DRep votes | 3 s | 4 s | 4 s | 4 s | 6 s |
| 5 attested votes + Frank's refusal + Alice's change + Bob's second key + Sybil | 61 s | 59 s | 78 s | 65 s | 100 s |
| regression transactions (rogue script registration, two-withdrawal transaction, Erin's and Dave's second keys, phase-2-invalid transaction) | 24 s | 22 s | 26 s | 25 s | 43 s |
| 2 forgeries refused at build | 2 s | 2 s | 3 s | 2 s | 5 s |
| **wait for the DRep stake snapshot** (node and Yaci Store) | **153 s** | **153 s** | **122 s** | **132 s** | **11 s** |
| tally + offline re-run + check + report + stop | 6 s | 6 s | 7 s | 6 s | 11 s |

`vote prepare` (proving-key load plus one proof) took 6.3–6.6, 5.9–6.1, 6.8–9.4, 6.4–7.7 and
9.5–13.4 s per vote in these five runs (8 proofs per run); the slower runs ran under a higher load.
`relay build` took 0.7–2.1 s. Frank's refusal took 0.2–0.3 s, before any proof. The three SPEC
v1.1 runs after the review fixes took 325, 322 and 322 s, with the phases of the first two v1.2
runs. The total hardly depends on the steps before the snapshot wait: the wait ends at the epoch
boundary (slot 1,200 of the fresh chain) plus Yaci Store's lag, so a slower phase before it
shortens it. In `101918Z` the phases before the wait took about 120 s longer than in `091956Z`,
and the wait 121 s less.

Except in `101918Z`, the epoch-boundary wait before the tally dominates. On Cardano a new
delegation affects DRep voting power only at the next stake snapshot. The script therefore polls
the node's `drep-stake-distribution` and Yaci Store until both reflect both DReps; the devnet's
epoch is 5 minutes. The per-proof time is the 72 MB proving-key load plus one Groth16 proof on 10 shared
cores.

On Linux x86_64 the script ran twice on 2026-10-07, both times on the same Apple M4 in
`linux/amd64` containers, whose x86_64 code Rosetta translates (so the timings are those of
emulation, not of x86_64 hardware): in a container set up by the Linux steps of the
[Getting started](../docs/GETTING-STARTED.md#tools-on-linux-x86_64) (Ubuntu 24.04), `run-20261007T004127Z` took 336 s, and
in the Docker image (`docker run … cardano-pop demo`) `run-20261007T012227Z` took 327 s. Each ran
125 steps, with 6 expected refusals, 0 unexpected results and the self-check passed; `vote
prepare` took 11.4–18.2 and 11.4–13.6 s, the devnet start 47.1 and 51.4 s, and the stake-snapshot
wait 11 and 42 s. These two runs are not in `demo/output/`: they ran in disposable containers.

## Robustness

- **Epoch alignment.** The survey (`end_epoch "auto"`) and its Info action must land in one epoch
  (CIP-179: `end_epoch = proposal epoch + govActionLifetime`). The script keeps a wide margin
  (`--min-epoch-slots 150`, i.e. 2½ min of a 5-min epoch) and tries the pair up to three times in
  all if an epoch boundary still slips in between.
- **UTC-day boundary.** A personhood attestation is valid only within its UTC day (SPEC §6.2). If
  the voting phase (step 6) starts within 20 minutes of UTC midnight, the script waits for the
  next day first, so every attestation shares one `today`.
- **Stake snapshot.** Before the tally the script waits until the node's DRep stake distribution
  (what the tally sums) reflects both delegations and Yaci Store's (the cross-check, which lags the
  epoch boundary) shows the same values; it fails after 15 minutes. `check_report.py` then refuses
  a stake-weighted result with a zero total, a tie, a DRep missing from the distribution or a
  disagreement between the two sources.
- **Confirmation.** Every `pop` transaction waits until the node has it in the ledger and Yaci Store
  has indexed it; the Sybil transaction (raw `cardano-cli`) is likewise waited for before the tally.

## Reproducing the tally offline

The report directory under `demo/state/reports/<survey>/` (and the archived copy in
`demo/output/run-<UTC>/report/`) holds the exact tally inputs. The demo runs
`pop tally --offline <dir>`, which re-runs the cip179 tally on the saved `chain-txs.json` and
`ledger-view.json` and checks that the recomputed CIP-179 and personhood report equals
`report.json` as a value and byte for byte. `ledger.json` (the stake-weighted section, which
needs the node) is not recomputed.

A saved report reproduces only with a `pop` that writes the same `report_version` as its
`report.json`, because the tally rules and the report format change with the version. For any
other version, `pop tally --offline` stops before reading the inputs and says why. The five SPEC
v1.2 runs have version 3. The six older runs (`run-20261003T032020Z` … `run-20261003T051030Z`,
SPEC v1.1) and `pop-cli-verify-20261003T020242Z` have version 2. Re-running their tallies needs
the `pop` that wrote them. Checked after the first two v1.2 runs: `pop tally --offline` reproduced
both archived v1.2 reports byte for byte, and for `run-20261003T051030Z/report` it stopped with
"has report_version 2, but this pop writes report_version 3". None of the three archives was
modified. Checked again after `091424Z` and `091956Z`: both archived reports reproduced byte for
byte, and the SHA-256 of every file in the two archives was the same before and after. Checked
once more on 2026-10-03 at 10:28Z (`uptime` load 14.04), after the `license` line was removed
from `onchain/aiken.toml` (the blueprint's preamble changed, its scripts did not): all five v1.2
archives reproduced byte for byte and were unchanged, and `run-20261003T051030Z` was refused as
before. In `101918Z` the demo's own `tally.offline` step had already reproduced its report.
