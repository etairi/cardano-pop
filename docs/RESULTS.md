# Demo results

What the end-to-end demo ([`demo/run-demo.sh`](../demo/run-demo.sh)) does, what it produced, and the
measured figures. [`demo/README.md`](../demo/README.md) has every detail, and
[`GETTING-STARTED.md`](GETTING-STARTED.md) how to run it.

## Outcome

The demo's survey asks "Should Cardano fund a personhood pilot?" (Yes, No, Abstain) and is linked
from an Info action. Two DReps vote on the action in the ledger; five adults with personhood
credentials answer the survey through a relayer. The two signals disagree, which is the point of the
demonstrator. From the last recorded run, `run-20261003T101918Z`
([`demo/output/report.md`](../demo/output/report.md)):

| tally | Yes | No | outcome |
|---|---:|---:|---|
| stake-weighted DRep vote on the Info action (ledger; the node's DRep stake distribution, epoch 4) | 295.616902 ADA, 3.2 % (DRep Minnow) | 8,995.616550 ADA, 96.8 % (DRep Whale) | **No** |
| one person, one vote (personhood tally, SPEC §8): 5 persons, 5 counted responses | 3 (60.0 %) | 2 (40.0 %) | **Yes** |
| for comparison: CIP-179 v5 Keyholder responses without the personhood rule (8 keys) | 4 | 4 | tie |

Counted: Alice No (she changed her Yes), Bob Yes (his second key), Carol Yes, Dave Yes, Erin No (her
second key). Excluded or refused:

* **the Sybil:** `sybil1` answers Yes as a plain Keyholder, without an attestation; CIP-179 v5 counts
  it, the personhood tally does not ("not attested");
* **the double votes:** Bob and Erin each attest a second key with the same credential. Both keys
  get the same nullifier, so only the latest key's response counts ("attestation superseded");
* **the duplicate identity:** the issuer refuses Mallory a credential under Alice's national id with
  another PRF key;
* **the underage applicant:** Frank (born 2012-01-01) holds a credential, but `pop vote prepare`
  refuses before proving, since he is not adult on the voting day;
* **the forged attestations:** Carol's attestation with a different required signer, or with its
  nullifier plus `q`, is rejected by `pop_attest` when the relayer builds the transaction; nothing is
  submitted;
* **the issuer keys of small order:** Register transactions for the identity `(0, 1)` and for
  `(0, q − 1)`, of order 2, are refused by the deployed `issuer_registry` when `cardano-cli` builds
  them; a control with a key of prime order passes. Under either key anyone could forge credentials
  ([DESIGN §6](DESIGN.md#6-security-analysis), "Registry entries");
* **the regression transactions:** a phase-2-invalid transaction carrying two attestations is
  ignored, so Dave's Yes keeps counting; an attestation-shaped redeemer on a second,
  always-succeeding script withdrawal is not taken for an attestation, while Erin's honest one in the
  same transaction counts.

Both tallies are **provisional**: taken in epoch 4, while the survey and the Info action run to
`end_epoch` 9. A final report needs a tally from epoch 10 on (25–30 more minutes on the devnet),
which the demo does not wait for; a *Final* report was produced once, in an earlier verification run
of `pop` under SPEC v1.1 ([`report-s`](../demo/output/pop-cli-verify-20261003T020242Z/report-s/report.md)).

## The scenario

[`demo/run-demo.sh`](../demo/run-demo.sh) runs the protocol of [`docs/SPEC.md`](SPEC.md) (v1.2) on
a fresh devnet with the `pop` tool; for the clients that misbehave on purpose, which `pop` refuses to
be, it uses `demo/lib/adversary.py` and plain `cardano-cli`.

| actor | role |
|---|---|
| `mock-nid`, "Mock National ID Authority" | the issuer: a zkbk Schnorr/Jubjub key, a mock applicant check, one registry entry |
| Alice, Bob, Carol, Dave, Erin | adults with national ids `NID-001` … `NID-005`; they vote |
| Frank | born 2012-01-01 (`NID-006`): gets a credential, cannot attest |
| Mallory | asks for a second credential under Alice's `NID-001`, with a fresh `K` |
| Whale, Minnow | DReps with 9,000 and 300 ADA, each delegated to itself |
| owner, proposer, relayer | create the survey, propose the Info action, pay for the persons' votes |
| `sybil1`, `squatter`, `tester` | a Keyholder without personhood; the adversary registering small-order issuer keys; the wallet of regression 1 |

The script's sections:

0. **Fresh devnet, keys, scripts.** Stops this checkout's devnet if it runs and starts a fresh chain;
   `cargo build --release -p pop-cli`; `pop setup` (keeps the committed keys); `pop onchain build`
   (compiles a copy of `onchain/`, refuses scripts that differ from the published blueprint
   `onchain/plutus.json`, checks every hash with `cardano-cli`); `pop deploy` (publishes both scripts
   as reference scripts and registers `pop_attest`'s reward account).
1. **The issuer** registers its entry. The adversary `squatter` then builds, with `cardano-cli`
   (pop-core refuses such keys), Register transactions for the issuer keys `(0, 1)` and
   `(0, q − 1)`, correct in every other respect; `cardano-cli conway transaction build` refuses both,
   and the control, built the same way with a key of prime order, passes and is not submitted.
   `demo/lib/small_order_replay.py` replays the two refused script contexts offline: the deployed
   registry fails on both, and the same script without its small-order line accepts both.
2. **Credentials.** Six holders receive credentials (off-chain); Mallory's request is refused.
3. **DReps.** Whale and Minnow register and delegate to themselves.
4. **Survey and Info action.** The owner creates the survey
   [`demo/fixtures/pilot-survey.json`](../demo/fixtures/pilot-survey.json) (one single-choice question,
   roles DRep and Keyholder, key 9 naming the issuer's entry); the proposer submits an Info action
   whose anchor links it, in the same epoch (the pair is tried up to three times).
5. **DRep votes.** Whale votes No and Minnow Yes on the Info action, each answering the survey as a
   DRep in the same transaction.
6. **Person votes,** each through `pop vote prepare`, `relay build`, `vote cosign`, `relay submit`:
   * Alice Yes, Bob No, Carol Yes, Dave Yes, Erin No; Frank's `vote prepare` is refused;
   * Alice changes her vote to No with her existing key, without a new proof;
   * Bob votes Yes with a second key and a second attestation (the same nullifier);
   * `sybil1` answers Yes with a plain CIP-179 transaction built with `cardano-cli`;
   * **regression 1:** a valid transaction with two script withdrawals: `pop_attest`'s, carrying
     Erin's honest attestation for a second key (No again), and an always-succeeding script's,
     carrying an attestation-shaped entry for the Sybil's key. That script's reward account sorts
     before `pop_attest`'s in the ledger's order but after it as a bech32 string, so only a tally that
     follows the ledger's order attributes the redeemers correctly;
   * **regression 2:** Dave proves a second key (No); the relayer's transaction carries it next to
     Carol's attestation, whose key does not sign, so `pop_attest` fails. Submitted with
     `is_valid = false`, the transaction is included and its collateral taken;
   * two forgeries reusing Carol's package are refused at build.
7. **Tally.** Waits for the epoch boundary at which the node's DRep stake distribution, and Yaci
   Store's, include both delegations; runs `pop tally`, reproduces the report byte for byte with
   `pop tally --offline`, and runs the self-check `demo/lib/check_report.py`.
8. **Report** copied to `demo/output/`, with the cost of each attested vote.
9. **Devnet stopped,** also on failure (an exit trap).

The six expected refusals. Each must fail with its own message, so that a crash or a broken argument
list does not pass for the refusal:

| step | refused | by |
|---|---|---|
| `small_order.identity.build`, `small_order.order2.build` | Register of an issuer key of small order | `issuer_registry`'s minting purpose, evaluated by `cardano-cli conway transaction build` |
| `issuer.issue.mallory` | a second PRF key for `NID-001` | the issuer's PAV oracle (`pop issuer issue`) |
| `vote.prepare.frank` | an attestation by a holder who is not adult on the voting day | `pop vote prepare`, before proving (the circuit would be unsatisfiable) |
| `attack.wrong_signer` | Carol's attestation without her `kh` among the required signers | `pop_attest` (`voter ∈ required_signers`), at build |
| `attack.tampered_nullifier` | Carol's attestation with nullifier + `q` | `pop_attest` (range check `0 ≤ nullifier < q`), at build |

The self-check fails the run unless the personhood tally is exactly Yes 3 / No 2 over 5 persons, as
[above](#outcome), and the stake-weighted totals, taken from the node's DRep stake
distribution with both DReps in it and confirmed by Yaci Store, are both positive with No winning
strictly, so that the two outcomes differ (the ADA amounts and the raw CIP-179 counts in the table
above are reported, not checked); the Sybil is excluded and each double vote counted once; both
regression transactions are handled as SPEC §8 requires; every label-17 value matches its
transaction's auxiliary-data hash; the report states and passes the SPEC v1.2 registry-entry rule;
and both small-order Registers were refused while the control passed. Together with the expected
refusals and the replay step, every run thus checks the personhood tally, the stake-weighted
outcome, and each exclusion and refusal listed above. The last run took 323 s for 125 steps, with 6
expected refusals and 0 unexpected results. Details: [`demo/README.md`](../demo/README.md).

## Measured figures

| quantity | value | source |
|---|---|---|
| attestation circuit | 256,611 constraints, 8 public inputs, FFT domain 2¹⁸ (the zkbk fork's ShowVRC: 277,730 constraints) | [`pop-core.md`](measurements/pop-core.md#circuit-size) |
| proving one attestation (10 cores) | median 1.73–1.79 s in five runs on 2026-10-02 (PDT); 2.46 s in a re-run on 2026-10-03 while another job used about two cores | [`pop-core.md`](measurements/pop-core.md#groth16-timings-release-all-cores) |
| loading the proving key | 3.56–3.89 s in the same five runs (5.44 s in the re-run) | [`pop-core.md`](measurements/pop-core.md#proving-key-loading) |
| `pop vote prepare` in the demo (key load, proof, package) | 5.9–13.4 s per vote in the five SPEC v1.2 runs, depending on the load | [`demo/README.md`](../demo/README.md#timing) |
| sizes | proving key 72,260,784 B; verifying key 776 B (812 B as Plutus Data); proof 192 B; one attestation in the redeemer 665 B (CBOR, with a two-skip `H(ctx)` hint; about 35 B per skipped counter) | [`pop-core.md`](measurements/pop-core.md#sizes) |
| `pop_attest`, one attestation | 3,067,433,913 CPU steps and 433,889 memory units: 30.7 % of the per-transaction CPU limit (10×10⁹) | [`COSTS.md` §1.1](../onchain/COSTS.md#11-pop_attest-withdraw-real-key) |
| … per transaction and per attestation | 1,020,045,436 CPU per transaction + 2,047,388,477 per attestation at `H(ctx)` hint counter 2 (real key, from the measured rows); at counter 0, 2,028,290,173 per attestation (derived). In short ≈ 1.02×10⁹ + 2.03×10⁹, plus ≈ 9.6×10⁶ per skipped hash-to-curve counter | [`COSTS.md` §1.4](../onchain/COSTS.md#14-derived-figures) |
| … on the devnet | 3,048,491,658–3,077,145,183 CPU per attested vote in the five SPEC v1.2 runs (`H(ctx)` counters 0–3) | [`demo/README.md`](../demo/README.md#vote-transaction-cost-execution-units-of-the-submitted-transactions) |
| attestations per transaction | at most 4 (four cost 9,209,599,344 CPU, 92.1 % of the limit); a fifth never fits; about 8 per block | [`COSTS.md` §1.1, §1.4](../onchain/COSTS.md#14-derived-figures) |
| `issuer_registry` Register | 121,434,526 CPU (`H(ipk)` counter 0) to 140,314,555 (counter 2), of which the small-order check adds 3,083,647 (3,035,647 in isolation); Update 62,360,232 | [`COSTS.md` §1.3](../onchain/COSTS.md#13-issuer_registry-no-groth16-key) |
| devnet transactions | relayed attested vote 1,364–1,470 B, fee 540,887–551,039 lovelace (≈ 0.54–0.55 ADA); vote change 490 B, 185,785 lovelace; Register 1,183–1,219 B, 311,646–314,981 lovelace | [`demo/README.md`](../demo/README.md#vote-transaction-cost-execution-units-of-the-submitted-transactions) |
| script fee of one attestation at mainnet prices | 246,198 lovelace (≈ 0.25 ADA) for the execution units; size and reference-script fees come on top | [`COSTS.md` §1.4](../onchain/COSTS.md#14-derived-figures) |
| demo | 319–324 s end to end in the five SPEC v1.2 runs; the last: 323 s, 125 steps | [`demo/README.md`](../demo/README.md#timing) |
| deployed scripts (SPEC v1.2) | `issuer_registry` `f5106ba82c81276365c9cb0cf3b51340257f3e8c3a83582b4346a911` (4,205 B); `pop_attest` applied to that registry and the verifying key `af3a15819488c84aabb4ba4f196c816d5a4e93d5ef14da539a795edb` (4,926 B; unapplied template `5fa529d311aad9c950a04560af26994ad89a910ff2c25e7a9f83e930`, 4,072 B); `circuit_id` `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c` | [`onchain/README.md`](../onchain/README.md#applying-the-parameters-registry_policy-then-vk), [`COSTS.md` §1.4](../onchain/COSTS.md#14-derived-figures), [`report.md`](../demo/output/report.md) |

The timings come from one machine, an Apple M4 (4 performance and 6 efficiency cores, 16 GB) under
macOS 27.0.1 with Rust 1.99.0, shared with other jobs; the sources record the load average of every
run. They are measurements at that load, not bounds: the re-run of 2026-10-03 was 37–42 % slower
than the earlier medians. Execution units are deterministic for a given script and argument; the
mainnet limits and prices are those of protocol version 11.0 ([`COSTS.md`](../onchain/COSTS.md)).
