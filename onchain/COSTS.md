# On-chain costs (Plutus V3, Aiken v1.1.24)

All numbers are Plutus execution units (CPU steps / memory units). They are deterministic for a
given script and argument: machine load does not affect them (SPEC v1.2 runs on 2026-10-02 PDT:
`eval_ctx.py` at 23:12, `uptime` load averages 3.19 3.35 4.50, in `measurements/uptime.txt`; the
variants of §5 at 23:15 under load 2.43 3.02 4.16; `aiken check -t silent` at 23:30; Apple M4,
10 cores, macOS 27.0.1). The reference-input and skip-size effects quoted in §1 and §2 were
measured on 2026-10-03 at 08:33Z with `demo/lib/cost_effects.py measure` (load 5.81 5.90 5.94).

**SPEC v1.2** changed only `issuer_registry`: Register also refuses an `ipk` of small order
(§1.3). `pop_attest` is unchanged (template hash `5fa529d3…`), so every `pop_attest` figure below
is the v1.1 measurement, reproduced exactly with `pop_attest` applied to the new registry hash
`f5106ba8…` (its value does not affect the cost).

**Which verifying key.** Every `pop_attest` figure says which key produced it:
* **real**: pop-core's verifying key of the attestation circuit (`artifacts/keys/vk.json`,
  `circuit_id` `36de50bc…211c`, 8 public inputs) with pop-core's real Groth16 proof
  (`artifacts/vectors`, copied to `lib/pop/vectors_generated.ak`). Its `H(ctx)` hint has
  counter 2. `pop_attest` is applied as for a deployment: to this project's `issuer_registry`
  hash and the real key.
* **sim**: the TEST-ONLY key with a known trapdoor and simulated proofs of
  `vectors/sim_attest.json` (`scripts/g16sim.py`). It is used for what the one real proof cannot
  show: the double-vote attacks with proofs that do verify for the attacker's inputs, and
  attestations whose `H(ctx)` needs 0, 1 or 3 skipped counters (the cost per skipped counter).
  Groth16 verification costs the same for both keys when the public inputs have the same sizes
  (§3: 2,937,036,561 CPU each), so the sim figures carry over. At equal counter (2) one real
  attestation costs 168,187 CPU (0.005 %) less than the sim one, exactly the difference between
  their two `H(ctx)` hints in isolation (§2).

**Cost model.** `aiken check` and `aiken uplc eval` use Aiken's built-in PlutusV3 cost model. The
research probe compared it entry by entry with the live mainnet PlutusV3 model (protocol 11.0,
Koios, 2026-10-02): 0 of 350 parameters differ. I did not repeat that comparison. The builtin
costs quoted below come from that mainnet model (the probe's copy:
[`../docs/research-probe/ledger-facts/v3_costmodel_named.json`](../docs/research-probe/ledger-facts/v3_costmodel_named.json)),
and I re-derived the three Groth16 builtin sums of §3 from it: `G1_uncompress` 52,948,122,
`G2_uncompress` 74,698,472, `millerLoop` 254,006,273, `mulMlResult` 2,174,038, `finalVerify`
333,849,714, `G1_scalarMul` 76,433,006 + 8,868 per 64-bit word of the scalar, `G1_add` 962,335.

**Limits and prices** used below (mainnet, protocol 11.0; from the research notes' Koios snapshot
of 2026-10-02, [`../docs/research-probe/ledger-facts/koios_api_cli_pp.json`](../docs/research-probe/ledger-facts/koios_api_cli_pp.json),
not re-fetched): per transaction 10,000,000,000 CPU / 16,500,000 memory; per block
20,000,000,000 CPU / 72,000,000 memory; prices 0.0000721 lovelace/CPU step and 0.0577
lovelace/memory unit; reference scripts 15 lovelace/byte (first tier). `aiken uplc eval` stops at
the same per-transaction budget: its over-budget report for the 5-attestation run below shows
`CPU -41015210` and `Mem 14541714` remaining after 10,041,015,210 CPU and 1,958,286 memory, i.e.
a budget of exactly 10×10⁹ CPU and 16.5×10⁶ memory.

Commands (from `onchain/`):

```sh
~/.aiken/bin/aiken build                                                # plutus.json
python3 scripts/eval_ctx.py --json measurements/eval_ctx.json             # §1 (also eval_ctx.txt)
~/.aiken/bin/aiken check -t silent > measurements/aiken_check_silent.json # §2, §3 (probes)
python3 scripts/measure_variants.py --json measurements/verify_all_variants.json   # §5
```

The probes of §2 and §3 must run with `-t silent`: with the default trace level, the `expect`
decoders in the probes and baselines carry traces whose cost does not cancel in the difference
(the 5-input Groth16 probe then reads 2,540,470,616 instead of 2,539,016,652; measured in v1.1,
not repeated).

## 1. Validators on complete ScriptContexts

`scripts/eval_ctx.py` applies the parameters to `pop_attest` with `aiken blueprint apply` (the
README procedure), builds full V3 ScriptContexts (16-field TxInfo, redeemer map, ScriptInfo) and
runs the compiled scripts with `aiken uplc eval`. Nothing can be constant-folded here: the
context is the script's runtime argument, as on chain. Contexts are minimal: one fee input, the
registry reference input, one change output. Real vote transactions also reference the UTxO
holding `pop_attest` as a reference script: it costs nothing when it sorts after the registry
UTxO, and 4,081,509 CPU / 14,012 memory when it sorts first, because `find_issuer` examines it
(`demo/README.md`, `demo/lib/cost_effects.py measure`). Other inputs and outputs were not
measured. Before running, the script checks that pop-core's vector files are the ones of the copy
`lib/pop/vectors_generated.ak` (same CBOR).

`pop_attest` decompresses the verifying key and computes `e(α, β)` once per transaction
(`attest.verify_all`), then checks each attestation. Rejected transactions therefore cost at
least that fixed part (about 1.02×10⁹; §4): the rejection rows below cost 1.42–1.48×10⁹ even when
the first check of the first entry fails. This matters only for scripts that fail; a builder
evaluates the transaction before submitting it.

### 1.1 `pop_attest` withdraw, real key

pop-core's attestation (`H(ctx)` counter 2), in a transaction valid during the whole day `today`
(the vector's interval) that references the registry UTxO of pop-core's issuer entry. The
`n`-attestation rows repeat the same entry, which the script verifies `n` times.

| Scenario | CPU | Memory | % of tx CPU | outcome |
|---|---:|---:|---:|---|
| 1 attestation | 3,067,433,913 | 433,889 | 30.7 % | accepted |
| 2 attestations | 5,114,822,390 | 822,115 | 51.1 % | accepted |
| 3 attestations | 7,162,210,867 | 1,210,341 | 71.6 % | accepted |
| 4 attestations | 9,209,599,344 | 1,598,567 | 92.1 % | accepted |
| 5 attestations | > 10,000,000,000 | | | over budget (stopped at 10,041,015,210) |
| `today + 1`, transaction valid on that day | 3,065,987,256 | 426,125 | | rejected (pairing) |
| another voter, who signs | 3,065,987,256 | 426,125 | | rejected (pairing) |
| proof `A` and `C` swapped | 3,065,987,256 | 426,125 | | rejected (pairing) |
| 4 entries, the 4th with `A` and `C` swapped | 9,209,000,687 | 1,596,103 | | rejected (pairing) |
| nullifier + q | 1,425,218,826 | 108,641 | | rejected (range check) |
| voter not signing | 1,431,431,125 | 129,797 | | rejected |

### 1.2 `pop_attest`, sim key

| Scenario | CPU | Memory | % of tx CPU | outcome |
|---|---:|---:|---:|---|
| withdraw, 1 attestation, `H(ctx)` counter 0 | 3,048,335,609 | 394,349 | 30.5 % | accepted |
| … 1 attestation, counter 1 | 3,057,890,830 | 414,119 | 30.6 % | accepted |
| … 1 attestation, counter 2 | 3,067,602,100 | 434,390 | 30.7 % | accepted |
| … 1 attestation, counter 3 | 3,077,157,321 | 454,160 | 30.8 % | accepted |
| … 2 attestations (counters 0, 1) | 5,087,084,056 | 765,935 | 50.9 % | accepted |
| … 3 attestations (counters 0, 1, 3) | 7,146,002,047 | 1,180,692 | 71.5 % | accepted |
| … 4 attestations (counters 0, 1, 3, 2) | 9,196,267,870 | 1,578,809 | 92.0 % | accepted |
| … 5 attestations (the 4 above + the first again) | > 10,000,000,000 | | | over budget (stopped at 10,012,766,591) |
| … 1 attestation, withdrawal amount 2 ADA | 3,048,335,609 | 394,349 | 30.5 % | accepted |
| … wrong nullifier | 3,046,664,952 | 385,185 | | rejected (pairing) |
| … `−H(ctx)` attack: other-root hint, nullifier `q − n`, proof valid for these inputs | 1,483,833,979 | 257,762 | | rejected (hint: root choice) |
| … skip-a-valid-counter attack: proof valid for the attacker's inputs | 1,483,371,703 | 257,693 | | rejected (hint: skip proof) |
| … registry datum with `prf_base_x + q` | 1,458,390,042 | 214,580 | | rejected (datum range) |
| … nullifier + q | 1,424,581,724 | 108,385 | | rejected (range check) |
| … voter not signing | 1,430,794,023 | 129,541 | | rejected |
| … validity interval past the day | 1,439,221,761 | 151,317 | | rejected |
| … no upper validity bound | 1,434,359,439 | 130,736 | | rejected |
| publish `RegStaking` (deposit `Nothing`) | 3,905,896 | 14,151 | | accepted |
| publish `RegStaking` (deposit `Just 2 ADA`) | 3,905,896 | 14,151 | | accepted |
| publish `UnRegStaking` | 1,745,896 | 651 | | rejected |
| publish `DelegStaking` (always abstain) | 1,745,896 | 651 | | rejected |
| spend (any) | 939,695 | 392 | | rejected |

### 1.3 `issuer_registry` (no Groth16 key)

Register verifies `H(ipk)` from the redeemer's hint, checks that `ipk` is on Jubjub (SPEC v1.1
§6.1) and, since SPEC v1.2, that `ipk` is not of small order (`ipk_x ≠ 0`, `ipk_y ≠ 0`,
`ipk_x² + ipk_y² ≢ 0`). pop-core's vector is its sample issuer's entry, whose `H(ipk)` hint has
counter 2; the fixture issuer is the zkbk ShowVRC key of the sim scenario, whose hint has counter
0. The small-order and other-key rows are the fixture issuer's Register transaction with the
`ipk`, true `H(ipk)` and hint of the case (`vectors/sim_attest.json`, `registry_register`
`small_order` and `accepted`; `ℓ` is the order of the prime-order subgroup).

| Scenario | CPU | Memory | % of tx CPU | outcome |
|---|---:|---:|---:|---|
| mint `Register`, pop-core vector (`H(ipk)` counter 2) | 140,314,555 | 365,697 | 1.40 % | accepted |
| … pop-core's copycat datum, `prf_base = −H(ipk)` | 139,066,555 | 357,897 | | rejected (`prf_base` ≠ hint output) |
| mint `Register`, fixture issuer (counter 0) | 121,434,526 | 327,862 | 1.21 % | accepted |
| … without the admin signature | 59,052,090 | 169,807 | | rejected |
| … with a reference script on the registry output | 43,699,773 | 126,665 | | rejected |
| … `prf_base = −H(ipk)`, honest hint | 119,690,526 | 316,962 | | rejected (`prf_base` ≠ hint output) |
| … `prf_base = [2]·H(ipk)`, honest hint | 119,690,526 | 316,962 | | rejected (`prf_base` ≠ hint output) |
| … hint skipping the valid counter to another point | 91,742,298 | 253,247 | | rejected (hint: skip proof) |
| … `ipk` off the curve (same `ipk_x`, so the true `H(ipk)`) | 64,659,991 | 190,230 | | rejected (curve check) |
| … `ipk = (0, 1)`, the identity, with its true `H(ipk)` | 65,345,213 | 190,488 | | rejected (small order; SPEC v1.1 accepted it) |
| … `ipk = (0, −1)`, order 2 | 65,399,516 | 190,494 | | rejected (small order) |
| … `ipk = (√−1, 0)`, order 4 | 65,663,460 | 190,510 | | rejected (small order) |
| … `ipk` of order 8 | 66,383,638 | 190,556 | | rejected (small order) |
| … another key of prime order `ℓ` (counter 3) | 149,670,476 | 384,364 | 1.50 % | accepted |
| … the twin `(x, −y)` of the fixture key, order `2ℓ` (counter 0) | 121,434,526 | 327,862 | 1.21 % | accepted |
| … the fixture key + `(√−1, 0)`, order `4ℓ` (counter 1) | 130,796,516 | 346,529 | 1.31 % | accepted |
| … the fixture key + a point of order 8, order `8ℓ` (counter 5) | 168,394,456 | 421,698 | 1.68 % | accepted |
| spend `Update` | 62,360,232 | 186,601 | 0.62 % | accepted |
| … `Update` changing `ipk_x` | 51,413,810 | 148,806 | | rejected |
| … `Update` merging two registry NFTs into one output | 43,040,442 | 127,196 | | rejected |
| spend `Close` | 30,302,000 | 93,033 | 0.30 % | accepted |
| mint `Retire` (the same Close tx) | 9,719,090 | 34,259 | 0.10 % | accepted |
| spend junk (no NFT, no signature) | 14,348,272 | 43,059 | 0.14 % | accepted |

**What the small-order check costs.** In isolation 3,035,647 CPU and 8,526 memory (probes
`cost_small_order_*` in `lib/pop/costs.test.ak`, the same for both issuer keys; on a key of large
order all three clauses run: two comparisons with 0, two 255-bit squarings, an addition, a `mod q`
and a third comparison). Both accepted Register vectors cost exactly 3,083,647 CPU and 8,826
memory more than under SPEC v1.1 (fixture issuer 118,350,879 → 121,434,526; pop-core vector
137,230,908 → 140,314,555): the check plus 3 machine steps (48,000 CPU, 300 memory). Rejected
Register transactions that pass the new check grew by other amounts (+1,723,647 CPU for the
fixture issuer's `prf_base` and hint rejections, +4,923,647 for pop-core's copycat), because Aiken
arranged the compiled program differently around the new call (the decoded UPLC differs beyond
the call itself). A build of this code without the call is byte-identical to the v1.1 script
(hash `816ba101…`, 4,080 bytes) and reproduces every v1.1 Register figure exactly (checked with
`eval_ctx.py` on a temporary copy); I did not trace the per-path differences. Rejections that
fail before the new check (no signature, reference script, off-curve) and the Update, Close,
Retire and junk spends cost exactly what they cost under v1.1. A key of small order is rejected
before its hint is verified, so those rows cost about half an accepted Register; the twin has the
fixture key's `x`, hence its hint and exactly its cost. On the devnet, the deployed registry
refused the demo's Register transactions for `(0, 1)` and `(0, −1)`. Replayed with `aiken uplc
eval` on the script contexts that cardano-cli printed, they fail at exactly the identity and
order-2 figures of this table, and the same contexts pass on a build without the small-order call
(`demo/README.md`, `demo/lib/small_order_replay.py`; 2026-10-03).

**`H(ipk)` check (SPEC v1.1).** Before SPEC v1.1, Register cost 56,244,176 CPU (fixture issuer).
The `H(ipk)` check added 62,106,703 CPU at counter 0 (118,350,879 − 56,244,176 in v1.1: the hint
verification, 47.9×10⁶ in isolation (§2), plus decoding the hint, `T_IPK ‖ LE32(ipk_x)` and the
curve equation) and about 9.4×10⁶ per skipped counter (v1.1: pop-core's vector, 2 more skips and
other field values: +18,880,029; v1.2 rows relative to the fixture issuer at counter 0: 9,361,990
for 1 skip, 9,411,983 per skip for 3, 9,391,986 per skip for 5, each also with other field
values). The hint verification is 46.7 % of the pop-core Register (§2: 65,572,813 of
140,314,555). (Under SPEC v1.1 the Update, Close, Retire and junk spends had grown by
96,000–144,000 CPU over v1, 6–9 machine steps, because the compiled program's shared definitions
changed with the new Register code; SPEC v1.2 left them unchanged.)

### 1.4 Derived figures

Arithmetic on the tables above; §4 splits the cost.
* **Real key**: the 2nd, 3rd and 4th entries each add exactly 2,047,388,477 CPU and 388,226
  memory (identical entries, `H(ctx)` counter 2), so a transaction costs
  **1,020,045,436 + n × 2,047,388,477 CPU** for `n` such entries. Each skipped hash-to-curve
  counter costs about 9.6×10⁶ (sim key, single-attestation rows: 9,555,221 / 9,711,270 /
  9,555,221 for the 1st/2nd/3rd skip; the 2nd also changes the root-sign bit to 0, which costs
  156,049 more, so each of these skips costs 9,555,221; a skip whose check divides a 4-word
  instead of a 5-word number costs 6,069 less, see §2). The real entry's two skips are of the
  4-word kind and its bit is 1, so an entry at counter 0 with bit 1 adds 2,047,388,477 −
  2 × 9,549,152 = **2,028,290,173** (derived; equal to the sim-key counter-0 row minus the fixed
  part, 3,048,335,609 − 1,020,045,436, as the two keys cost the same, §3). An earlier version of
  this file subtracted the 1st and 2nd sim-key skips instead and gave 2,028,121,986, 168,187 too
  low. In short: about **1.02×10⁹ per transaction + 2.03×10⁹ per attestation**, plus about
  9.6×10⁶ per skipped counter.
* One real attestation uses 30.7 % of the per-transaction CPU limit and 2.6 % of its memory
  limit; memory is never the constraint (4 attestations: 9.7 %).
* At most **4 attestations per transaction** (real key: 9.21×10⁹ CPU, 92.1 % of the limit, at
  counter 2 each; measured). By the formula, 4 entries fit while their counters sum to at most
  about 90; for 4 entries of the same survey (same `H(ctx)`, same counter) that is a counter of at
  most 22, and a counter of 23 or more has probability about 2⁻²³ per survey (each counter is
  skipped with probability about 1/2). A fifth entry never fits (1.02 + 5 × 2.03 ≈ 11.2×10⁹;
  measured with both keys: over budget).
* At most **8 per block** (two 4-attestation transactions, 18.4×10⁹ of 20×10⁹) if a block carried
  nothing else.
* Script execution fee at mainnet prices, real key: one attestation ⌈0.0577 × 433,889 +
  0.0000721 × 3,067,433,913⌉ = 246,198 lovelace (≈ 0.25 ADA); four in one transaction 756,250
  lovelace, i.e. 189,062 per attestation; size and fixed fees come on top. Register (pop-core
  vector): 31,218 lovelace (v1.1: 30,486).
* The ledger's `RegStaking` certificate for a Conway `reg_cert` carries `Just deposit` from
  protocol 10 on (cardano-ledger `transTxCert`), although stdlib v4 types the field as `Never`; the
  publish handler only matches the constructor, and both encodings are accepted (rows above).

Script sizes (`compiledCode` bytes): `issuer_registry` 4,205 (4,080 in SPEC v1.1, 1,808 before;
it contains the hash-to-curve hint check since v1.1 and the small-order check since v1.2);
`pop_attest` 4,072 unapplied and 4,926 with a 9-point
verifying key applied (real or sim). As a reference script, `pop_attest` costs about
15 × 4,926 = 73,890 lovelace per referencing transaction (first tier of the reference-script
fee). Vote transactions reference the registry UTxO, not the registry script (the UTxO carries no
reference script), so the larger registry script costs nothing there.

## 2. Hash-to-curve hint verification (`h2c.verify`, SPEC §2.2)

`lib/pop/costs.test.ak`: each probe decodes its fixture from Data (`hide`) and is paired with a
baseline that decodes the same fixture without verifying; component = probe − baseline.

| Input (fixture) | counter | CPU | Memory |
|---|---:|---:|---:|
| survey index 0 | 0 | 47,891,290 | 120,662 |
| survey index 1 | 1 | 56,679,960 | 137,504 |
| survey index 14 | 2 | 65,624,679 | 154,847 |
| survey index 15 | 3 | 74,413,349 | 171,689 |
| survey index 1392 | 12 | 153,499,241 | 323,267 |
| real attestation's `H(ctx)` (pop-core) | 2 | 65,456,492 | 154,346 |
| real Register's `H(ipk)` (pop-core; 49-byte input `T_IPK ‖ LE32(ipk_x)`) | 2 | 65,572,813 | 154,837 |

Small-order check of Register (SPEC v1.2; `cost_small_order_fixture_issuer` and
`cost_small_order_real_issuer`, each minus its baseline, which decodes the same datum and
evaluates the same final clause): **3,035,647 CPU / 8,526 memory** for both issuer keys (§1.3).

Without skips: **47.9×10⁶ CPU** (1.6 % of one attestation). Each skipped counter adds **about
8.8×10⁶ CPU** (8,788,670 / 8,944,719 / 8,788,670 per skip from the first four rows, the second
including the root-sign bit below; about 17×10³ memory) in isolation, and 9,555,221 or 9,549,152
(below) in the full validator (§1.2, single-attestation rows, which also decode the extra hint
element). Two BLAKE2b-256 calls, one 63-byte `bytearray_to_integer` and the skip equation per
counter. The same counter costs different amounts for different inputs (the real `H(ctx)` hint
168,187 CPU less than the fixture at counter 2) for two reasons. A root-sign bit of 0 costs 156,049
more (the operation that causes it was not traced). And the skip equation ends with
`g·(y² − 1) % q`, whose dividend fits in 4 64-bit words for about 31 % of skips and needs 5 otherwise;
`modInteger` is priced by operand size, and with the 4-word divisor `q` the 4-word case costs 6,069
CPU less (cost model: 161,159 against 167,228; no memory difference). The fixture at counter 2 has
bit 0 and two 5-word skips, the real hint bit 1 and two 4-word skips: 168,187 = 156,049 + 2 × 6,069.
`47,891,290 + 8,788,670 × counter − 6,069 × (4-word skips) + 156,049 × [bit 0]` reproduces all six
`H(ctx)` rows of the table exactly, and `demo/lib/cost_effects.py measure` measures the 6,069 CPU
directly in the full validator (`demo/README.md`). The counter limit 32 bounds the worst case at
about 48×10⁶ + 32 × 9.7×10⁶ ≈ 0.36×10⁹ CPU. Each counter is skipped with probability about 1/2, so
the expected counter is about 1.

## 3. Groth16 verification (`groth16.verify`)

Same probe/baseline method; the baseline decodes the verifying key, inputs and proof. These rows
measure the generic `groth16.verify`, which decompresses the whole key on every call (one proof
per transaction costs the same in `pop_attest`).

| Case | key | public inputs | CPU | Memory |
|---|---|---:|---:|---:|
| zkbk ShowVRC, real arkworks proof (`vrc5_*`) | ShowVRC test key | 5 | **2,539,016,652** | 72,935 |
| attestation circuit, pop-core's real proof (`real8_case`) | **real** | 8 | **2,937,036,561** | 96,065 |
| simulated proof (`sim_*`) | sim | 8 | 2,937,036,561 | 96,065 |

The real and the simulated 8-input checks cost exactly the same: every public input of both is
a 4-word scalar except `today` (1 word), and the points have fixed sizes.

Per-input marginal of `vk_x` (`cost_vk_x_{0..5}`: `ic₀ + Σ_{i<k} xᵢ·icᵢ₊₁` on the 5-input key):
exactly **133,904,967 CPU / 12,042 memory per input** for each of the 5 steps (one G1 decompression
52,948,122 + one 255-bit scalar multiplication 76,468,478 + one G1 addition 962,335 = 130,378,935
from the cost model, the rest is machine steps and the probe's `list.take`).

**8-input estimate** from the measured 5-input cost and the marginal:
2,539,016,652 + 3 × 133,904,967 = 2,940,731,553 CPU. The measured 8-input cost, 2,937,036,561,
is 0.13 % lower: the marginal includes the probe's `list.take`, and input 7 (`today`) is a
1-word scalar (scalar-multiplication cost grows by 8,868 CPU per 64-bit word).

Cross-check against the builtin-only formula of the ledger research,
`4·ML + 2·mulML + FV + (ℓ+4)·G1_uncompress + 4·G2_uncompress + ℓ·(G1_scalarMul + G1_add)`:
2,516,703,933 for ℓ = 5 and 2,907,840,738 for ℓ = 8; the measured costs exceed them by 22.3×10⁶
(0.9 %) and 29.2×10⁶ (1.0 %) of machine steps and list handling.

In `pop_attest` the key-dependent part is paid once per transaction: decompressing α and
`ic₀ … ic₈` (10 G1), β, γ, δ (3 G2) and the Miller loop `e(α, β)`, 1,007,582,909 CPU of builtins.
Per proof remain: decompressing A, C (G1) and B (G2), three Miller loops, two Miller-loop
products and the final verification, 1,280,811,325 CPU of builtins, plus `vk_x` with 8 scalar
multiplications and additions, 619,419,900 for the real inputs (seven 4-word scalars and the
1-word `today`; the same sizes as the sim fixture). All three sums re-derived from the mainnet
cost model (preamble).

## 4. Where the cost goes (real key)

Derived from §1.1: the per-attestation part is the exact marginal of an identical entry
(`H(ctx)` counter 2), the fixed part the rest of the 1-attestation total.

| Part | CPU | share of 1 attestation |
|---|---:|---:|
| **Per transaction**: decoding the parameters and context, decompressing the key, `e(α, β)` | 1,020,045,436 | 33.3 % |
|   of which builtins (§3, cost model) | 1,007,582,909 | |
| **Per attestation**, counter 2 | 2,047,388,477 | 66.7 % |
|   of which Groth16 per-proof builtins (§3, cost model) | 1,280,811,325 | 41.8 % |
|   of which `vk_x`: 8 scalar multiplications and additions (§3, cost model) | 619,419,900 | 20.2 % |
|   of which `H(ctx)` hints, counter 2 (§2, the real hint in isolation) | 65,456,492 | 2.1 % |
|   rest: decoding the entry, statement digest, registry lookup and datum decoding, signer, validity and range checks, machine steps of the Groth16 code | 81,700,760 | 2.7 % |
| total (§1.1, 1 attestation) | 3,067,433,913 | |

## 5. Implemented and not implemented options

* **Decompress the verifying key once per transaction (implemented).** Measured with
  `scripts/measure_variants.py` (`measurements/verify_all_variants.{json,txt}`; CPU of the
  `pop_attest` withdraw scenarios of §1, "(fail)" = stopped at the 10×10⁹ budget, so the number is
  not the full cost). Real key, pop-core's attestation repeated:

  | `verify_all` variant | 1 | 2 | 3 | 4 attestations |
  |---|---:|---:|---:|---:|
  | before: generic `groth16.verify` per entry (key decompressed per entry) | 3,080,945,512 | 6,156,629,867 | 9,232,314,222 | 10,148,595,533 (fail) |
  | **shipped**: key decompressed once, passed to a recursive per-entry loop as parameters | 3,067,433,913 | 5,114,822,390 | 7,162,210,867 | 9,209,599,344 |
  | key `let`-bound once, captured by a `list.all` closure | 3,067,433,913 | 5,114,822,390 | 7,162,210,867 | 9,209,599,344 |
  | IC points decompressed into a `List<G1Element>` | 3,583,754,807 | 6,059,191,852 | 8,534,628,897 | 10,027,995,361 (fail) |

  With the sim key (counters 0, 1, 3, 2) the same file gives 3,048,335,609 / 5,087,084,056 /
  7,146,002,047 / 9,196,267,870 for the shipped variant and the same pattern otherwise. Each
  further attestation now costs about 2.05×10⁹ instead of 3.08×10⁹, which makes room for a
  fourth attestation per transaction (8 instead of 6 per block). The closure variant compiles to
  different code with exactly the same cost in Aiken v1.1.24; the shipped form keeps the key out
  of the loop by construction rather than by an optimizer decision. A `List<G1Element>` is
  Data-encoded: the points are recompressed and decompressed again, 0.43×10⁹ more per entry
  (real key: 2,475,437,045 − 2,047,388,477 = 428,048,568; ≈ 8 G1 decompressions).
* **Precomputed issuer part of `vk_x` (not implemented).** `ipk.x`, `H(ipk).x`, `H(ipk).y` are
  fixed per issuer, so `P = ic₀ + x₀·ic₁ + x₃·ic₄ + x₄·ic₅` could be stored compressed and used
  instead of `ic₀`. With the key already decompressed once per transaction this saves three scalar
  multiplications and additions per attestation (3 × (76,468,478 + 962,335) ≈ 0.23×10⁹, cost
  model) and three G1 decompressions per transaction (≈ 0.16×10⁹); by the formula of §1.4 a fifth
  attestation would then just fit (≈ 0.86×10⁹ + 5 × 1.797×10⁹ ≈ 9.85×10⁹ at counter 0; an
  estimate, not measured). It changes `IssuerDatum` (SPEC §6.1), and `P` depends on the verifying
  key, which the unparameterized registry does not know. An unchecked `P` lets whoever writes it
  make chosen statements verify (`P = −Σ_{other i} xᵢ·icᵢ₊₁` gives `vk_x = O`, and then
  `A = α, B = β, C = O` passes), so the chain would have to check it. This is a SPEC change, not
  an implementation detail.
* **Cheaper hint arithmetic (not implemented).** Comparing `(lhs − rhs) mod q = 0` instead of
  reducing both sides would remove about half of the `mod` operations in `h2c.verify` (≤ 1 % of an
  attestation, about 3 % of a Register).
