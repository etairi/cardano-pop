# pop-core measurements

Crate: `crates/pop-core` (the Rust cryptographic core of `docs/SPEC.md`). All numbers below were
produced in this repository by the commands shown; nothing is copied from elsewhere except where a
row says "research" (the earlier zkbk probe, for comparison).

Four sessions (times in PDT; the SPEC v1.2 session continued past midnight): three on
2026-10-02, two with timings (SPEC v1, v1.1) and one pass/fail session (SPEC v1.2), and a timing
re-run on 2026-10-03:

* **SPEC v1** (15:33–15:42): the first version of the crate; the Groth16 keys in
  `artifacts/keys` were generated then (OsRng setup at 15:33).
* **SPEC v1.1** (17:46–17:55): `H(ipk)` via `hash_to_curve_b256`, `π_pk`, PAV renewals, the
  registry `Register` hint and the issuer authorization. The circuit and the keys are unchanged:
  the circuit size below was re-measured and is identical, `gen-vectors` reused `artifacts/keys`,
  and `attest.pk`, `attest.vk`, `vk.json` and `vk.plutus.json` have the same SHA-256 before and
  after (`circuit_id` = `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c`).
* **SPEC v1.2** (23:17–23:29): the registry refuses an `ipk` of small order (SPEC §6.1, §8 rule
  5). Only the registry checks changed in pop-core (`registry::is_small_order`,
  `check_register_datum`, `register_datum_violation`); the circuit, the keys and the vectors in
  `artifacts/` are unchanged (no timing was re-measured; see "SPEC v1.2" below).
* **Re-run** (2026-10-03, 01:37–01:38 PDT = 08:37–08:38Z): `measure 5 1` again on the same
  sources and keys, during the final review, while another job used about two cores; it was
  slower throughout (the "re-run" columns below).

## Environment

| | |
|---|---|
| machine | Apple M4, 10 cores (4 performance + 6 efficiency), 16 GB (`sysctl machdep.cpu.brand_string hw.ncpu hw.perflevel0.physicalcpu hw.perflevel1.physicalcpu hw.memsize`) |
| OS | Darwin 27.0.0 (macOS) |
| toolchain | `rustc 1.99.0 (b940084d7 2026-09-28)`, `cargo 1.99.0`, release profile (`opt-level = 3`) |
| libraries | arkworks 0.5 (`ark-groth16` with `parallel`), fp-snark (zkbk fork, branch `bls12-381-credentials` @ 6b52cb5), rayon with 10 threads |
| randomness | `OsRng` for setup and proving (no fixed seeds) |
| load | the machine was shared with other jobs: `uptime` load averages are listed with each run; in the v1 session `mediaanalysisd` used about 2 cores right after run 2 (15:37, `ps -A -o %cpu=,comm= \| sort -rn`) |

## Circuit size

Command: `cargo test --release -p pop-core --test circuit honest_circuit_is_satisfied_and_reports_size -- --nocapture`
(also printed by the `measure` example below; identical in every timing session, the re-run included).

| quantity | value |
|---|---|
| constraints | **256,611** |
| instance variables (8 public inputs + the constant 1) | 9 |
| witness variables | 248,647 |
| constraints + instance variables | 256,620 |
| QAP / FFT domain (`D::new(256,620)`, arkworks `LibsnarkReduction`) | **2^18 = 262,144** (margin 5,524) |

For comparison (research, not re-measured with this repository's code: the research probe's
[`../research-probe/zkbk-probe/out/constraints.txt`](../research-probe/zkbk-probe/out/constraints.txt),
whose `constraints` binary printed the same figures again on 2026-10-03, and the probe notes,
which cite `cargo test --release --locked -p fp-snark --test show_vrc_bls12_381
honest_show_is_satisfiable_and_reports_size` in the zkbk repo): zkbk ShowVRC has 277,730
constraints and needs a 2^19 domain.

Per part (`AttestCircuit::constraint_breakdown`, same command):

| constraints | part (SPEC §5.3) |
|---:|---|
| 6 | public inputs (on-curve checks of `H(ipk)`, `H(ctx)`) |
| 80,030 | 1. four Merkle openings (leaves 0, 1, 5, 6) + `parse_leaf` |
| 95,535 | 2. issuer Schnorr verification (72-byte message) + key / schema id / root bindings |
| 73,542 | 3. holder Schnorr verification (32-byte message) + statement / leaf-0 bindings |
| 252 | 4a. `KeyVar` (252 bits) |
| 3,873 | 4b. `x([K]·H(ipk))` (variable base) = leaf 1 |
| 3,274 | 5. `x([K]·H(ctx))` (variable base) = nullifier |
| 99 | 6. `today < 2^32`, `adult_since ≤ today ≤ expiry` (3 × 33) |
| **256,611** | total |

## Groth16 timings (release, all cores)

Command: `cargo run --release -p pop-core --example measure -- <prove_runs> <setup_runs>`

| | v1 run 1 (`measure 5 2`) | v1 run 2 (`measure 7 2`) | v1.1 run 1 (`measure 5 1`) | v1.1 run 2 (`measure 5 1`) | re-run (`measure 5 1`) |
|---|---|---|---|---|---|
| `uptime` before | 15:35, load 22.59 / 10.68 / 7.56 | 15:36, load 14.86 / 11.22 / 8.10 | 17:52, load 7.74 / 9.84 / 7.92 | 17:52, load 8.12 / 9.66 / 7.94 | 01:37, load 4.90 / 5.47 / 5.75 |
| `uptime` after | 15:35, load 18.00 / 11.01 / 7.83 | 15:37, load 13.52 / 11.47 / 8.35 | 17:52, load 8.12 / 9.66 / 7.94 | 17:53, load 9.27 / 9.83 / 8.09 | 01:38, load 9.27 / 6.68 / 6.19 |
| setup (each run) | 2.70 s, 2.69 s | 2.57 s, 2.53 s | 2.56 s | 2.57 s | 2.98 s |
| prove (median; min–max) | 1.79 s; 1.75–2.05 s (5 runs) | 1.75 s; 1.73–1.96 s (7 runs) | 1.73 s; 1.72–1.80 s (5 runs) | 1.76 s; 1.75–1.78 s (5 runs) | 2.46 s; 2.16–2.52 s (5 runs) |
| verify incl. `prepare_verifying_key` (median of 100) | 2.15 ms | 2.09 ms | 2.08 ms | 2.08 ms | 2.64 ms |
| verify with a prepared key (median of 100) | 1.36 ms | 1.54 ms | 1.32 ms | 1.30 ms | 1.67 ms |
| witness build (`build_witness`, median) | 9.93 ms | 8.65 ms | 7.73 ms (5 runs) | 7.75 ms (5 runs) | 15.05 ms (5 runs) |

The load averages include other processes (and in the v1 session this session's own builds).
The times vary with what else runs, more than the load averages show: the re-run's median proof
took 2.46 s, 37–42 % longer than the earlier medians (1.73–1.79 s), although its load averages
were lower than in v1 run 1. During the re-run another job used 1.8–2.7 cores
(`ps -A -o %cpu=,comm=` before and after; in the v1 session, `mediaanalysisd` was seen using about
2 cores right after run 2). The times are therefore measurements of this shared machine at the
recorded load, not bounds. One more v1.1 run (`measure 5 1`, 17:50–17:51,
load 10.15 / 10.36 / 7.93 before, 10.11 / 10.40 / 8.07 after), made before the example reported
medians for issuance, gave setup 2.60 s, prove median 1.74 s (1.73–1.79 s), verify 2.05 ms /
1.32 ms, witness build median 8.35 ms, proving-key reads 3.56 s / 19.30 s, and single samples of
the request (413 µs), the issuer's proof checks (435 µs), issuance (7.92 ms) and a registration
(605 µs, hint counter 3).

## Issuance and registration (SPEC v1.1)

Same command and runs as the v1.1 columns above; medians of 50 runs each (`n_small` in
`examples/measure.rs`), one issuer and one holder per run of the example.

| | v1.1 run 1 | v1.1 run 2 | re-run (2026-10-03) |
|---|---|---|---|
| issuance request: `P_U`, `π_PRF`, `π_pk` (`IssueRequest::new`) | 334 µs | 311 µs | 311 µs |
| the issuer's proof checks alone (`IssueRequest::verify_proofs`: subgroup checks, `π_PRF`, `π_pk`) | 411 µs | 393 µs | 407 µs |
| issuance (`issue`: all checks, PAV oracle, Merkle tree, issuer signature; in-memory PAV) | 7.13 ms | 7.58 ms | 9.05 ms |
| registration (`Registration::new`: `H(ipk)` hint, authorization signature, all checks) | 481 µs (hint counter 1) | 437 µs (hint counter 0) | 462 µs (hint counter 0) |

For comparison, the v1 runs measured the request (then `P_U` and `π_PRF` only) at 0.22 / 0.23 ms
and issuance at 8.45 / 8.31 ms (single samples, not medians).

## Sizes

`measure` (every timing session, the re-run included), `ls -l artifacts/keys`, and the CBOR in
`artifacts/vectors/attestation.json` / `artifacts/keys/vk.json` (v1.1 vectors):

| artefact | size |
|---|---|
| proving key, compressed (`artifacts/keys/attest.pk`) | 72,260,784 B |
| proving key, uncompressed | 144,521,520 B |
| verifying key, arkworks compressed (`attest.vk`) | 776 B (uncompressed 1,544 B) |
| verifying key as Plutus Data (`VerifyingKey` record, CBOR) | 812 B |
| proof (A ‖ B ‖ C, ZCash compressed) | 192 B |
| one `Attestation` redeemer entry (CBOR, hint with 2 skips) | 665 B; the redeemer list: 667 B |
| `IssuerDatum` (CBOR, 64-byte `info` = the issuer's authorization) | 241 B (v1, with a 37-byte text `info`: 214 B) |
| `Register { seed, prf_hint }` mint redeemer (CBOR) | 295 B (hint counter 0), 331 B (1), 365 B (2, the vector), 400 B (3): about 35 B per skip |

## Proving-key loading

Same command (`measure`, after writing the key to a temporary file):

| | v1 run 1 | v1 run 2 | v1.1 run 1 | v1.1 run 2 | re-run |
|---|---|---|---|---|---|
| write (compressed) | 147 ms | 137 ms | 104 ms | 106 ms | 146 ms |
| read, `read_proving_key` (parallel decompression, rayon) | **3.89 s** | **3.66 s** | **3.64 s** | **3.65 s** | 5.44 s |
| read, arkworks `deserialize_with_mode(Compress::Yes, Validate::No)` (sequential) | 20.01 s | 19.33 s | 19.52 s | 20.97 s | 24.66 s |

The file format is arkworks' compressed serialization either way; `read_proving_key` only parses
it in parallel (unit test `parallel_proving_key_reader_matches_arkworks`, and the slow test
`slow_key_files_and_circuit_id` checks equality with the in-memory key). `gen-vectors` loaded
`artifacts/keys/attest.pk` in 4.22 s, 5.79 s and 7.30 s in its three v1.1 runs (17:46, 17:47,
17:55; load averages up to 17.3, other jobs running).

## Hash-to-curve hints

Command: `cargo test --release -p pop-core --lib counter_statistics -- --nocapture`

Over 2,000 inputs (`"stats" ‖ LE4(i)`, i < 2000), the histogram of the hint counter
(= number of skipped attempts) was `[998, 525, 241, 118, 60, 31, 11, 9, 4, 3]` for counters 0–9:
1,002 inputs (50.1%) needed at least one skip, mean 0.972 skips per input. This matches a
geometric distribution with parameter 1/2. Exactly, for a uniformly random `y` an attempt finds
a point with probability `(4ℓ − 4)/q = 1/2 − 2⁻¹³⁰·⁸` (Jubjub has `8ℓ` points; of the `4ℓ − 1`
values of `y` with a non-zero square `u`, the 3 values `0, ±y₈` give small-order points; computed
with Python integer arithmetic from the SPEC constants). The on-chain limit `counter ≤ 32` (33
attempts) is therefore exceeded with probability ≈ 2⁻³³ per input, treating the BLAKE2b digests
as a random oracle; since SPEC v1.1 this also bounds the issuer keys that cannot be registered,
which `IssuerSecret::generate` discards.

## On-chain cost indications (not the validators)

`gen-vectors` cross-checks the vectors in a scratch Aiken project with a builtins-only
implementation written from the SPEC (`crates/pop-core/src/bin/vectors_check.ak`;
`aiken check --plain-numbers`, Aiken v1.1.24, its built-in PlutusV3 cost model). The test budgets
include test-harness overhead (record construction, constant decoding, extra assertions), so they
indicate, not measure, the cost of `pop_attest` and `issuer_registry`. v1.1 runs of 17:47 and
17:55 (identical budgets):

| test | cpu | mem |
|---|---:|---:|
| Groth16 check, 8 public inputs (`groth16_accepts_the_attestation`) | 2,924,221,952 | 57,881 |
| `H(ctx)` hint verification, counter 2 (`main_hint_verifies_and_gives_h_ctx`) | 68,143,730 | 157,151 |
| `H(ipk)` hint verification for `Register`, counter 2, plus the input construction and the comparison with the datum (`register_hint_gives_the_datum_prf_base`) | 72,636,094 | 165,963 |
| `ipk` on Jubjub + datum range checks (`register_ipk_on_curve_and_in_range`) | 1,772,541 | 6,909 |
| `ctx_bytes` + statement digest (`ctx_and_statement_match`) | 5,110,810 | 5,145 |

(SPEC v1.2: the fourth test is now `register_ipk_on_curve_not_small_order_and_in_range`, 2,804,835 /
10,515; the other four budgets are unchanged. See "SPEC v1.2" below.)

Command: `cargo run --release -p pop-core --bin gen-vectors -- --fresh` (prints the JSON report of
`aiken check` on stderr; `--keep-tmp` keeps the scratch project `artifacts/tmp/vectors-check-<pid>`).

## Encoding cross-checks (pass/fail)

| check | session | result |
|---|---|---|
| Aiken v1.1.24 `builtin.serialise_data` of `VerifyingKey`, `IssuerDatum`, `Attestation`, the redeemer list, an `H2CHint` with empty `skips` = pop-core CBOR (`gen-vectors` scratch project) | v1 (16/16 checks), v1.1 (22/22) | pass |
| Aiken, v1.1 additions: `serialise_data(Register { seed, prf_hint })` and of the hint, the `H(ipk)` hint verifies for `T_IPK ‖ LE32(ipk_x)` to the datum's `prf_base`, its skip witnesses are checked, `ipk` on the curve, the copycat base `−H(ipk)` is refused (the other-root hint fails only the root-sign check) | v1.1 | pass |
| cardano-cli 11.2.3.1 `conway transaction hash-script-data --script-data-file` on `artifacts/vectors/redeemer.json`, `issuer_datum.json`, `artifacts/keys/vk.plutus.json` = BLAKE2b-256 of the pop-core CBOR; same with `--script-data-cbor-file` | v1 | pass |
| cardano-cli 11.0.0.0 (`devnet/.home/cardano-node/bin/cardano-cli`) `conway transaction hash-script-data` with `--script-data-file` (detailed JSON) and with `--script-data-cbor-file` (binary CBOR) on the v1.1 `register_redeemer.json` (`29b1fb4e…`), `issuer_datum.json` (`fafb3291…`), `redeemer.json` (`2e73841e…`), and the copycat datum CBOR (`4464183a…`) = BLAKE2b-256 of the pop-core CBOR; checked on the files of both v1.1 `gen-vectors` runs (17:47 `--fresh`, 17:55 reusing the sample: the datum and the withdraw redeemer carry fresh randomness each run) | v1.1 | pass |
| `python3 crates/pop-core/scripts/xcheck_vectors.py`: `H(ipk)`, its hint, asset name, `Register` redeemer and datum CBOR recomputed with the on-chain component's independent Python references (`onchain/scripts/h2c_ref.py`, `plutus_data.py`); `π_PRF`, `π_pk` and the authorization signature verified by a Python Jubjub Schnorr verifier (28 checks) | v1.1 | pass |
| research encoder `plutus_data.py` on the VK, attestation, redeemer and datum records = pop-core CBOR | v1 | pass |
| known answer: ShowVRC's honest credential root recomputed with pop-core's Merkle parameters (`merkle_params_equal_show_vrc_derivation`) | both | pass |

## SPEC v1.2 (pass/fail; no timings)

2026-10-02, 23:17–23:29 PDT; `uptime` load averages 4.16 / 3.18 / 4.03 at the first run, 6.71 /
5.04 / 4.46 before the workspace run and 11.40 / 6.88 / 5.20 after it (other jobs running).

| check | result |
|---|---|
| `cargo test --release -p pop-core --lib registry`: the 8 points of small order (`registry::small_order_points`, checked: on the curve, distinct, `[8]·P = O`, orders 1, 8, 4, 8, 2, 8, 4, 8) are refused by `check_register_datum` with their true `H(ipk)` and a hint that verifies, and reported as `IpkSmallOrder` by the hint-free `register_datum_violation`; the twin `(x, −y)` and keys with an order-4 or order-8 torsion part are accepted by both (and refused by the stricter `issuer_public`); `Registration::new` refuses every small-order key (also with a forged `sk`), and a registration built around one fails `check()`; the identity forgery still verifies under zkbk's `Schnorr::verify` but no longer passes Register | 8 passed |
| `cargo test --release --workspace` (23:28–23:29, 59.2 s wall): pop-core 59 unit + 25 circuit + 5 Groth16 (slow tests included); cip179 73 + 11 + 21 + 19 + 1 doc; pop-cli 50 | 264 passed, 0 failed |
| the same after the review fixes (2026-10-03 00:18–00:19 PDT, 39.1 s wall including compilation; `uptime` load averages 6.29 / 6.17 / 6.77 before, 7.99 / 6.58 / 6.89 after): as above, pop-cli 51 (new: `tally::tests::offline_refuses_a_report_of_another_version`) | 265 passed, 0 failed |
| `python3 crates/pop-core/scripts/xcheck_vectors.py`: 28 checks, one more than in v1.1 ("ipk not of small order … and of prime order l"); the v1.1 row below says 28 checks, but the v1.1 script had 27 `check(` calls | ALL PASS |
| `gen-vectors` with the v1.2 `vectors_check.ak` (`register_ipk_on_curve_not_small_order_and_in_range` adds `ipk_x ≠ 0`, `ipk_y ≠ 0`, `ipk_x² + ipk_y² ≢ 0`), run on a scratch copy of `artifacts/` (keys and sample copied, real `artifacts/` SHA-256 unchanged; the copy deleted afterwards): `cargo run --release -p pop-core --bin gen-vectors -- --artifacts <scratch>/artifacts` | 22/22 Aiken checks pass; that test costs 2,804,835 CPU / 10,515 memory (v1.1 test: 1,772,541 / 6,909); the other four budgets of the "On-chain cost indications" table are unchanged |

## Reproduce

```sh
cargo test --release -p pop-core                       # all tests (unit, circuit, slow Groth16)
cargo run --release -p pop-core --example measure -- 5 1
cargo run --release -p pop-core --bin gen-vectors       # vectors + Aiken cross-check (keeps keys and sample)
python3 crates/pop-core/scripts/xcheck_vectors.py       # independent cross-check of the vectors
```
