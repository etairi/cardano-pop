# Design: one person, one vote for CIP-179 surveys

This document explains the proof-of-concept (PoC) in this repository: what it demonstrates, how it
maps onto the proof-of-personhood (PoP) paper and the zkbk library, why it needs no new CIP-179 role,
and what its security rests on. The byte-level protocol is normative in [`SPEC.md`](SPEC.md) (v1.2);
the proposed CIP text is [`../CIP-0179-updated.md`](../CIP-0179-updated.md).

> Numbers: every figure below cites where it was measured — [`measurements/pop-core.md`](measurements/pop-core.md)
> (circuit and prover), [`../onchain/COSTS.md`](../onchain/COSTS.md) (Plutus execution units, which are
> deterministic), or [`../demo/README.md`](../demo/README.md) (the devnet runs). Prover timings were taken on a
> shared machine under the load recorded with each run and vary with what else runs (a re-run on
> 2026-10-03 was 37–42 % slower than the earlier medians): they are measurements, not bounds.

## 1. What the PoC demonstrates

The IOG research memo "Proof of Personhood for Cardano Governance" (v0.2, 15 Jul 2026) asks for a
TRL3 demonstrator of a *personhood-weighted* governance signal that runs **alongside** stake-weighted
voting, e.g. for an Info action, without a ledger change. This PoC demonstrates, on a local Conway
devnet (protocol version 11, as mainnet):

1. a mock personhood-credential (PHC) issuer that certifies at most one PRF key per real-world
   identifier (the issuer's Sybil-resistance duty in the paper's model, [CGLMPS26, §1.1, §4]);
2. an on-chain **issuer registry** that anchors the issuer's public key and checks the derived PRF
   base `H(ipk)` (root of trust);
3. a CIP-179 survey, linked from an Info action, whose definition anchors the accepted issuers;
4. persons answering the survey **anonymously** with a zero-knowledge PoP attestation that is
   **verified on-chain by a Plutus V3 script** (Groth16 over BLS12-381, zkbk circuit);
5. DReps voting on the Info action (stake-weighted, ledger) and answering the survey;
6. a tally that reports the stake-weighted DRep result next to a **one-person-one-vote** result,
   and rejects double votes, unattested responses and failed transactions.

### 1.1 The memo's open questions

The memo lists questions to resolve for the TRL3 demonstrator and further open questions. Where this
PoC answers them:

| Memo question | Answer in this PoC | Status |
|---|---|---|
| Uniqueness method | the PoP construction of [CGLMPS26] as implemented by zkbk (Groth16 over BLS12-381, Schnorr over Jubjub, DDH PRF); a mock issuer certifies one PRF key per mock national id; one nullifier `x([K]·H(ctx))` per survey; trust model: the issuers' applicant validation (PAV error, §6) and an honest Groth16 setup (§6 "Trusted setup") | working choice (mock issuer) |
| Cross-issuer Sybil resistance | not solved: Sybil model 0 assumes that the accepted issuers jointly certify at most one PRF key per person (SPEC §3.1, §7); a person holding credentials with different `K` from two accepted issuers gets two nullifiers per survey (§6). A shared uniqueness attribute or an oblivious PRF among issuers would be needed. The demo has one issuer; the tally with two listed issuers is unit-tested only (`crates/cip179/tests/personhood.rs`) | open (assumed by Sybil model 0) |
| Venue, mechanism, test-node integration | a CIP-179 v5 survey linked from an Info action's CIP-108 anchor; persons answer as Keyholders with an attestation that `pop_attest` verifies; a local Conway devnet at protocol version 11 ([`../devnet/README.md`](../devnet/README.md)). Integration needs Plutus V3 with the BLS12-381 builtins (CIP-0381), Ogmios chain-sync for transaction validity, an indexer that serves label-17 bytes (Yaci Store here) and proposal anchors reachable over HTTP | local devnet only; `pop` is devnet-oriented (plain HTTP, test addresses, faucet funding) |
| Tying the identity to a DRep ID | not implemented (§7) | open |
| Voting model and outcome logic | one counted Keyholder response per nullifier, open until `end_epoch` (the linked Info action's expiry epoch); outcome reporting per SPEC §8 rule 7; no quadratic or other weighting; no hybrid outcome: the personhood and stake-weighted results are shown side by side, never merged | one person, one vote only |
| Participants | voters: verified persons (Keyholders, through a relayer) and DReps (a ledger vote plus a DRep response); ballot: the survey owner publishes the definition and a proposer submits the Info action (deposit 100,000 ADA on mainnet, 100 ADA on the devnet); credentials: one mock national-ID issuer anchored in `issuer_registry`; tally: anyone running `pop tally` with the accepted deployment | demo roles |
| Minimum credential model | checked inside the proof, never revealed (opened as private witnesses; the public inputs are only those of SPEC §5.2): the holder key, the issuer-specific pseudonym `k_U`, `adult_since` and `expiry`; `revocation_id` is reserved for revocation; `name`, `date_of_birth` and `citizenship` are hidden attributes in the style of zkbk's ShowVRC credential, unused by the predicate (SPEC §3) | done |
| Authentication compatible with Plutus | CIP-179 mechanism A with a fresh key, plus an on-chain eligibility attestation for that key (§4) | done |
| Issuer anchoring | `issuer_registry` entries, named by survey-definition key 9 (§3.2; SPEC §6.1) | done |
| Revocation | credential expiry and renewal implemented; revocation designed (SPEC §4), not in the circuit | deferred |
| On-chain feasibility | 3.05–3.08×10⁹ CPU for a transaction with one attestation, at most 4 per transaction (§5). The fork proves over BLS12-381 with Jubjub; upstream zkbk's `fp-snark` uses the BLS12-377/BW6-761 2-chain, for which Plutus has no builtins (the fork added BLS12-381/Jubjub configurations next to those in commit `9308bfd`) | done |
| Privacy model | §6 "Unlinkability" and "Relayers": argued (pseudorandomness of the DDH PRF with `H` modelled as a random oracle), not demonstrated: the devnet demo has one survey and one issuer, and the multi-issuer tally is unit-tested only (`crates/cip179/tests/personhood.rs`); no receipt-freeness or coercion resistance | argued |
| Legitimacy and adoption | out of scope for the primitive, as the memo says; the tally shows the personhood result beside the stake-weighted one and never merges them | out of scope |
| Relation to CIP-179 and the Info-action CIPs | [`../CIP-0179-updated.md`](../CIP-0179-updated.md); the Info-action CIPs: §7 | Info-action CIPs not evaluated |

## 2. Architecture

```
            issuance (off-chain)                         chain (Conway, PV11)
 ┌─────────┐ P_U, π_PRF, π_pk   ┌──────────┐   register   ┌──────────────────────────────┐
 │ holder  │ ─────────────────▶ │  issuer  │ ───────────▶ │ issuer_registry: NFT + datum │
 │ K, sk_U │ ◀───────────────── │ isk, PAV │  + H(ipk)    │  (ipk, H(ipk) checked from   │
 └────┬────┘     PHC (signed)   └──────────┘    hint      │   hints, admin, info=auth)   │
      │ per survey: fresh key kh, Groth16 proof           └──────────────┬───────────────┘
      ▼                                                                  │ reference input
 ┌─────────┐  proof package     ┌──────────┐  vote tx     ┌─────────────▼────────────────┐
 │  voter  │ ─────────────────▶ │ relayer  │ ───────────▶ │ pop_attest (withdraw-zero):  │
 │ signs kh│ ◀── co-sign body ─ │ pays fee │              │  H(ctx) from hints, Groth16, │
 └─────────┘                    └──────────┘              │  kh ∈ required_signers       │
                                                          ├──────────────────────────────┤
                                                          │ label 17: CIP-179 Keyholder  │
                                                          │ response by [0, kh]          │
                                                          └──────────────┬───────────────┘
                                                      Ogmios chain-sync + Yaci Store CBOR
                                                                         ▼
                                                          ┌──────────────────────────────┐
                                                          │ tally: CIP-179 v5 + one key  │
                                                          │ per nullifier                │
                                                          └──────────────────────────────┘
```

| Path | Component |
|---|---|
| `crates/pop-core` | zkbk-based cryptography: credential schema, issuance (π_PRF, π_pk, mock PAV with renewals), the attestation circuit, Groth16 setup/prove/verify, `hash_to_curve_b256` with hints, Plutus data encodings |
| `crates/cip179` | CIP-179 v5 codec, validation, tally, and the personhood eligibility rule |
| `crates/pop-cli` | the `pop` command-line tool (issuer, holder, survey, governance, vote, relay, tally) driving `cardano-cli`, Ogmios and Yaci Store |
| `onchain/` | Aiken validators `issuer_registry` and `pop_attest`; Groth16 and Jubjub hash-to-curve verification |
| `devnet/` | Yaci DevKit (non-Docker) local devnet scripts |
| `demo/` | the end-to-end demonstration script and its recorded output |

## 3. Protocol

### 3.1 Mapping onto the paper and zkbk

The paper's unlinkable construction (Fig. 3) has a user with a long-term PRF key `K`, a PHC whose
first attribute is the issuer-specific pseudonym `k_U = PRF_K(ipk)`, and VRC issuance *in a context*
`ctx`, which reveals the context-specific key and a vouch on a statement. A vote is exactly a VRC
issuance in the survey's context:

| Paper (Fig. 3) | This PoC |
|---|---|
| PHC with attributes `k_U ‖ att_U` | zkbk credential: canonical leaves `pk, pseudonym = k_U, name, date_of_birth, citizenship, adult_since, expiry, revocation_id` in a Pedersen Merkle tree, issuer Schnorr signature on `schema_id ‖ root` |
| `π_NIZK,PRF`, `NIZK_pk` at issuance | Schnorr proof of knowledge of `K` with `P_U = [K]·H(ipk)` (the §9.1 instantiation); holder Schnorr signature on the request (proof of knowledge of `sk_U`) |
| context `ctx` | the CIP-179 survey reference `(tx id, index)` |
| context key `k_{U,ctx}` | the nullifier `x([K]·H(ctx))` (`PRF_K(ctx)` as in `L_VRC`) |
| statement `st` | "my voting key for this survey is `kh`" |
| vouch | holder Schnorr signature on the statement under the certified holder key |
| predicate `f` | adult and credential unexpired on `today` |
| `NIZK_VRC` | Groth16 over BLS12-381 (the general-purpose SNARK path of §10) |

The circuit is the ShowVRC test circuit of the zkbk fork (`fp-snark/tests/common/show_vrc.rs`, the
fork's BLS12-381 version of the flow of upstream's `first_person_test_app6.rs`) with the changes of
[`SPEC.md` §1.2](SPEC.md); those that Plutus verification or per-survey voting forces are:

* **Context as a public input.** ShowVRC bakes its context into the circuit, which would require a new
  trusted setup and verifier per survey. `H(ctx)` becomes a public input exactly like `H(ipk)`.
* **On-chain-checkable hash to Jubjub.** Plutus has no Jubjub arithmetic and no BLAKE2b-512, so
  `hash_to_curve_b256` replaces zkbk's BLAKE2b-512 digest by two BLAKE2b-256 calls (same algorithm
  otherwise), and Plutus checks the derivation from hints (square root, non-residue witnesses for
  skipped counters, the three cofactor doublings) with integer arithmetic. This matters for
  soundness, not only convenience: a verifier that accepted a prover-chosen or registry-chosen base
  would let one credential produce several nullifiers — demonstrated with real proofs during review
  (base `−H` gives nullifier `q − N`; base `[2]H` gives a third). Hence `pop_attest` checks `H(ctx)`
  on every attestation and `issuer_registry` checks `H(ipk)` once, at registration.
* **Day-relative predicates.** `today` is a public input that the script ties to the transaction's
  validity interval; expiry and the 18th birthday are `UInt` day numbers (5 constraints to parse vs
  3,442 for zkbk's `Date`, measured on the fork's ShowVRC schema by the research probe,
  [`research-probe/`](research-probe/README.md); not re-measured for this circuit), which keeps the
  circuit under 2¹⁸.
* **Statement** = digest of `(survey_ref, kh)`, recomputed on-chain.

It also opens four attributes instead of five, and its keys come from a setup with OS randomness
instead of ShowVRC's fixed seed.

Circuit size *(measured)*: **256,611 constraints** (the fork's ShowVRC: 277,730), FFT domain 2¹⁸; per part
80,030 for the four Merkle openings, 95,535 and 73,542 for the issuer and holder Schnorr checks
(dominated by BLAKE2s), 3,873 + 3,274 for the two DDH PRF evaluations, 99 for the predicate.
Prover *(measured, shared machine)*: median 1.73–1.79 s per proof on 10 cores (five runs in the SPEC
v1 and v1.1 sessions; 2.46 s in a re-run on 2026-10-03 while another job used about two cores;
`measurements/pop-core.md`); proving key 72 MB (compressed); verifying key
776 B; proof 192 B. In the demo, a whole `pop vote prepare` (loading the proving key, proving,
writing the package) took 5.9–13.4 s in the five SPEC v1.2 runs (8 per run: 5.9–6.6 s in the
two runs under the lowest load, 9.5–13.4 s in `run-20261003T101918Z`, whose 1-minute load
average was 14.1–31.6 over its steps; `../demo/README.md`).

Why the paper's black-box (Groth–Sahai) path is not used on-chain: natively it proves about 68 times
faster but verifies about 29 times more slowly (paper Table 1, one core of an Apple M4
Pro: personhood proof generation 33.95 ms vs 2.30 s, verification 100.54 ms vs 3.5 ms). On Plutus
a Miller loop costs 254×10⁶ CPU and the final verification 334×10⁶ (`../onchain/COSTS.md`):
Groth16's four Miller loops, two Miller-loop products and one final verification already take
1.35×10⁹ of the 3.07×10⁹ CPU of one attestation (44 %; point decompression and scalar
multiplication take most of the rest). A verifier that is 29 times slower natively would therefore
probably not fit a transaction; this is an inference from native timings, and no Groth–Sahai
verifier was built or costed on Plutus. zkbk also does not implement the commit-and-prove part the
black-box path needs: its `fp-blackbox` crate has Groth15 signatures, Groth–Sahai proofs and
vouchable credentials with a Groth–Sahai proof of a vouch, but no PRF or context key.

### 3.2 Flow

1. **Issuer registration.** The issuer mints a one-shot NFT into the `issuer_registry` address. The
   inline datum holds its Jubjub key `ipk` (checked by the script to be a curve point not of small
   order), `H(ipk)` (checked by the script from a hint), an admin key hash, and in `info` the issuer's
   Schnorr signature authorizing that entry and admin.
2. **Issuance.** The holder sends `P_U = [K]·H(ipk)`, its holder key and attributes with `π_PRF`
   and `π_pk`; the issuer's PAV oracle (mock) admits an identifier once — later requests with the same
   `P_U` are renewals (new expiry, same nullifiers), a different `P_U` is refused — persists its state,
   then signs.
3. **Survey.** A CIP-179 definition with `eligible_roles` including Keyholder (4) and key 9
   `personhood_policy = [pop_attest hash, circuit_id, [issuer NFT …], sybil_model]`, linked from an
   Info action's CIP-108 anchor.
4. **Attestation + vote.** The voter makes a fresh key `kh`, proves the circuit, and gives the proof
   package to a relayer. The relayer builds a transaction with a withdrawal from `pop_attest`'s reward
   account (redeemer = attestation), the registry entry as a reference input, the CIP-179 Keyholder
   response from `[0, kh]` in label 17, `kh` as required signer, and a validity interval inside the
   UTC day `today`. The voter co-signs as `kh`; the relayer pays and submits.
5. **Changing a vote.** A new Keyholder response signed by `kh`; no new proof.
6. **Tally.** Only for a survey whose key 9 is well formed and has `sybil_model` 0 and whose
   `eligible_roles` include Keyholder, and only with an accepted deployment (verifier hash =
   reference script applied to the trusted VK and the registry `R`; `circuit_id` = that VK's; every
   listed `issuer_ref` under `R`, and none whose datum breaks a `Register` rule, SPEC §8 rule 5).
   Attestations after the survey definition bind keys
   to nullifiers (latest per nullifier); each eligible key's latest response counts once. The
   stake-weighted DRep result sums the node's DRep stake distribution of the current epoch; Yaci
   Store's is a cross-check (it lags the epoch boundary).

## 4. Why no new CIP-179 role or credential mechanism

The memo's initial evaluation lists three changes: (1) a new role tag, (2) a new authentication
mechanism because mechanism A cannot prove Plutus-script credentials and mechanism B only works
through governance votes, and (3) anchoring the valid issuers on the poll. Items 1–2 follow from
making the PoP verifier *the response credential*. Separating the two concerns removes them:

* **Credential proof** stays CIP-179 mechanism A: the response credential is the fresh key `kh`,
  which signs the transaction.
* **Personhood** becomes an *eligibility attestation* for `kh`, verified by a Plutus script.
  CIP-179 already defines Keyholder eligibility beyond key control as "enforced off-chain", and leaves
  weighting and aggregation to downstream tools that disclose their policy. "One counted response per
  nullifier" restricts which Keyholder responses count and weights none; the amendment specifies it
  for surveys with key 9, which makes it Sybil-resistant under the policy's Sybil model.
* **Item 3** is the only wire addition: optional definition key 9. CIP-179's versioning rule says
  optional keys are backward-compatible ("decoders ignore unrecognized keys"; its encoding section
  makes this a SHOULD), so `spec_version` stays 5, and version-5 tools that follow the rule keep
  parsing these surveys (no third-party CIP-179 tool was tested with a key-9 survey).

## 5. On-chain verification

| Item | Value |
|---|---|
| `pop_attest`, one attestation (8 public inputs) | 3.05–3.08×10⁹ CPU, 0.39–0.45×10⁶ memory for `H(ctx)` hint counters 0–3 *(measured with the real verifying key: on the devnet at counters 0–3, `demo/README.md`; in `onchain/COSTS.md` §1.1 at counter 2, 3,067,433,913 / 433,889)* |
| … each further attestation in the same transaction | ≈ 2.03×10⁹ CPU (the key is decompressed and `e(α,β)` computed once per run) |
| … each skipped hash-to-curve counter | ≈ 9.6×10⁶ CPU |
| mainnet limits per transaction / per block | 10×10⁹ / 20×10⁹ CPU steps |
| ⇒ attestations per transaction / per block | at most 4 / about 8 |
| `issuer_registry` Register / Update | ≈ 0.12–0.14×10⁹ / 0.06×10⁹ CPU *(measured, `onchain/COSTS.md` §1.3, SPEC v1.2 scripts: Register 121,434,526 at `H(ipk)` counter 0 and 140,314,555 at counter 2, including the `H(ipk)` hint check and the small-order check, which adds 3,083,647 CPU to each; Update 62,360,232. The five v1.2 devnet registrations cost 121,434,526 (three runs, `H(ipk)` counter 0 and sign bit 1), 121,590,575 (`run-20261003T091956Z`, counter 0, bit 0) and 130,790,447 (`run-20261003T101918Z`, counter 1 with one skip, bit 1); the adversary step's control Register, at counter 2 and sign bit 1, was evaluated at 140,158,506 and not submitted; `demo/README.md`)* |
| relayed attested vote on the devnet (≈1.4 KB) | fee ≈ 0.54–0.55 ADA *(measured, `demo/README.md`)* |

Four Miller loops are unavoidable: Plutus V3 cannot hold a precomputed `e(α,β)` (Miller-loop results
cannot be flat-encoded) and every verifying-key point is decompressed on each run. (An estimate of
≈1.2×10⁹ for "three Miller loops plus one precomputed pairing", quoted in the zkbk fork's
compatibility note, is not achievable on Plutus V3; see §8.)

## 6. Security analysis

Notation: an adversary may corrupt users, relayers, survey creators and some issuers, register
arbitrary registry entries, and observe the chain.

**Sybil resistance (one counted response per nullifier).** Per survey, a counted response requires an
eligible key, i.e. the key bound by the latest attestation for some nullifier `N`. If the Groth16 setup
was honest (Groth16's knowledge soundness, which [Gro16] proves against adversaries restricted to
generic bilinear-group operations, assumes that nobody knows the setup's trapdoor; see "Trusted
setup"), a valid attestation proves knowledge of a credential signed under the issuer key of an
anchored registry entry (precisely, under the point of the prime-order subgroup whose x-coordinate is
the entry's `ipk_x`; SPEC §6.1 covers the twin and mixed-order keys the registry accepts) whose
certified pseudonym `k_U = x([K]·H(ipk))` fixes `K mod ℓ` (the x-coordinate determines the subgroup
point), and `N = x([K]·H(ctx))` is a function of `K mod ℓ` and the survey. Both bases are guaranteed
to be the true hashes: `H(ctx)` by `pop_attest`'s hint check, `H(ipk)` by the registry's. Hence each
credential yields exactly one nullifier per survey, through any entry carrying that issuer key, and
each nullifier at most one eligible key. Whoever knows the trapdoor can instead attest any key under
any nullifier. One per *person* additionally needs:
* *issuer honesty* — the PAV oracle's error `ε_I` [§4] bounds mis-issuance by honest issuers;
* *Sybil model 0* — the accepted issuers jointly certify at most one PRF key per person: renewals keep
  `P_U`; a rotated issuer key may be listed alongside the old one only with a proof of equal `K`. A person
  holding credentials with different `K` from two accepted issuers gets two nullifiers. Stronger
  cross-issuer uniqueness needs a shared uniqueness attribute or an oblivious PRF among issuers.

One response per person does not mean that the person cast it: there is no receipt-freeness or
coercion resistance (out of scope). A person can hand over or sell `K`, the holder key and the
credential, which moves the vote without creating a second nullifier.

**Accepted deployments.** Key 9 names a verifier script by hash. A survey creator could name an
always-succeeding script, a verifier with a forgeable key, or a registry that admits forged entries,
and still display the genuine `circuit_id`. Tallies therefore apply key 9 only if its verifier hash is
the published `pop_attest` applied to a trusted verifying key and the published registry `R`,
`circuit_id` matches that key, every listed `issuer_ref` has policy id `R`, and no listed registry
entry's datum breaks a `Register` rule (SPEC §8 rule 5); otherwise they report "personhood not
applicable". The reference
tally takes `(VK, template, R)` from the repository (`artifacts/keys/attest.vk` and the published
blueprint `onchain/plutus.json`) and re-derives the verifier from them (UPLC parameter application,
byte-identical to `aiken blueprint apply`) instead of trusting `deploy/deployment.json`.

**Registry entries.** Registration is permissionless and the entry's `admin` is not bound to `ipk` on
chain. Copycat entries carrying an honest `ipk` are harmless for uniqueness (same `H(ipk)`, same
nullifiers), but a squatter could later close such an entry (no new attestations under it; earlier ones
keep counting) or, in phase 2, control its revocation root. The issuer's authorization signature in
`info` lets creators and tallies tell authorized entries apart. The registry refuses issuer keys of
small order: under `ipk_x = 0` the circuit's issuer key would be the identity, under which anyone can
sign, i.e. forge credentials for any number of nullifiers (found in review; SPEC v1.2 §6.1). The
demo builds Register transactions for `(0, 1)` and `(0, q − 1)` that are correct in every other
respect; the deployed registry refuses both when cardano-cli builds them against the devnet, and
replaying their script contexts shows that only the small-order check fails (`demo/README.md`).

**Relayers.** A relayer learns the package (response, `kh`, nullifier; nothing that names the person)
and decides when, and whether, a co-signed transaction is submitted. Every relayed transaction, a vote
change included, therefore carries an upper validity bound at most a TTL (600 slots) after it is built
and never after the survey's `end_epoch`. The voter co-signs only such a transaction, checks that the
attestation is the redeemer of `pop_attest`'s own withdrawal, and makes no new package for the survey
while a co-signed transaction can still land. A relayer can delay or drop a vote, but after the TTL it
can no longer submit it, so it cannot replay an older answer after a newer one. A voter who switches
away from a silent relayer waits at most the TTL.

**Binding.** The statement binds the survey and `kh`; `kh` must sign the transaction, which commits to
the label-17 metadata through `auxiliary_data_hash`. A third party can neither attach an attestation to
another key nor replay it without `kh`'s signature.

**Canonical public inputs.** `bls12_381_G1_scalarMul` reduces mod q, so `v` and `v + q` verify alike;
the script range-checks every public input it takes from a redeemer or datum, and the tally compares
canonical values. Groth16 proofs are re-randomisable, which is harmless because uniqueness is on the
nullifier and the statement, not on proof bytes.

**Unlinkability.** Across surveys, nullifiers are DDH-PRF outputs (pseudorandom under DDH with `H`
modelled as a random oracle) and keys are fresh. The transaction itself can link: the fee payer is
public, so votes go through a relayer and the voter's funded wallet never appears; IP-level and timing
correlation are out of scope. The issuer sees `k_U` at issuance but cannot compute `N` without `K`.

**Failed transactions and indexers.** A transaction included with `is_valid = false` keeps its
metadata in the block. The tally reads validity from Ogmios: a failed transaction spends its
collaterals, and a transaction whose validity Ogmios does not state is skipped with the inputs
reported incomplete. Yaci Store's `invalid` flag is unreliable on the devnet, although Yaci Store does
drop such transactions' metadata. Label-17 bytes come from Yaci Store and are used only if they
reproduce the auxiliary-data hash the body commits to, so an indexer can drop a response (the report
then says its inputs are incomplete) but cannot alter one. The demo puts a phase-2-invalid attestation
transaction and a transaction with a second, always-succeeding script withdrawal on chain as regression
cases; the tally ignores both forged entries.

**Anchors.** Whoever submits a proposal chooses its anchor URL, and the tally examines every proposal.
It reads an anchor from its local content-addressed store; otherwise it downloads it only if the
action can attach to the survey (expiry epoch = `end_epoch`), only over `http://`, with a 1 MiB cap, a
5 s timeout and no redirects. It never opens a `file://` URL from chain data.

**Trusted setup.** Groth16 needs a circuit-specific setup. The PoC runs a single-party setup with OS
randomness; production needs an MPC ceremony. (zkbk's test helper `circuit_setup()` uses a fixed seed:
its trapdoor is public and a forged proof was demonstrated during research,
`research-probe/zkbk-probe/src/bin/forge.rs`; it is not used here.)
The setup is also a privacy dependency. Groth16 is zero-knowledge for an honestly generated proving
key; the known results that keep it zero-knowledge under a maliciously generated one (subversion zero
knowledge [ABLZ17, Fuc18], after [BFS16]) need the prover to check the key, and `pop` loads it
without such a check (`groth16::read_proving_key` deserializes it with `Validate::No`, except for the
embedded verifying key; `pop setup --check-pk` only compares that verifying key). Voters therefore
trust the setup operator for anonymity as well as for soundness, until an MPC ceremony with a
verifiable transcript, or a prover-side key check, is in place.

**Withdraw-zero griefing.** Anyone can make the verifier's reward balance non-zero (e.g. by naming it as
a deposit-return account); the script does not require a zero amount and builders withdraw the exact
balance. Unregistration is refused by the publish handler, so the account cannot be closed.

## 7. Deviations and limitations

* Revocation is designed (paper §5.4: `revocation_id` attribute, non-membership against an
  issuer-published root in the datum) but not in circuit v1; v1 relies on credential expiry.
* Only one issuer type (mock PAV) and one credential per attestation. Shows that combine
  credentials and vouches (VRCs) from several independent issuers, which the paper offers against
  issuers that can be fooled ([CGLMPS26] §1.1, §5.2; more vouches per show, §10), are future work.
* The personhood tally restricts the Keyholder count to eligible keys (at most one counted response
  per nullifier) and weights nothing; CIP-179 v5 tools that ignore key 9 show raw Keyholder counts.
* Throughput: at most 4 attestations per transaction, about 8 per block. Batch Groth16 verification
  (with the public inputs in the Fiat–Shamir transcript — an existing Aiken batch verifier omits them
  and was shown to be forgeable during research) is future work.
* Hash-to-curve liveness: a survey whose `H(ctx)`, or an issuer key whose `H(ipk)`, needs more than
  33 attempts (≈2⁻³³) or hits a small-order candidate (`3/q ≈ 2⁻²⁵³` per attempt) cannot be attested,
  respectively registered (`IssuerSecret::generate` discards such issuer keys).
* **Personhood of DReps (the memo's "tying the identity to a DRep ID") is not implemented.** Persons
  answer as Keyholders with a fresh key per survey; DReps answer as DReps and vote in the ledger
  without an attestation, so the PoC can neither tell whether two DReps are one person nor weight DRep
  votes by personhood. `pop_attest` checks only that `voter` is 28 bytes and signs the transaction
  (`onchain/lib/pop/attest.ak`), so a DRep with a key credential could in principle attest its DRep
  key hash the same way (not tested); by SPEC §8 rule 4 the tally would count that key only for
  Keyholder responses. Specifying this needs a tally rule for attested DRep responses, a choice of
  context (per survey, or one fixed context so that all DReps of one person share a nullifier) and an
  account of what that reveals, since a DRep ID is public and long-lived.
* **Info-action CIPs.** The PoC depends on none of the Info-action CIPs the memo names. As read on
  2026-10-02: CIP-169 (*Governance Metadata - On-Chain Binding*) is *Proposed*, merged through pull
  request #1101 on 2026-07-21; CIP-185 (*Governance Action Addendums*, *Proposed*, pull request
  #1180) is open; CIP-184 (*Governance Proposal Feedback and Addenda*, pull request #1182) was closed
  without merge on 2026-08-07, after its update taxonomy, author-complete signing rule, no-widening
  constraints, binding statements and bootstrapping of update authority were absorbed into CIP-185,
  which leaves CIP-184's draft-proposal and feedback documents out of scope. The memo (15 Jul 2026)
  still describes 185 as merging 169 into 184, pending the authors' agreement. The PoC links the
  survey through CIP-179's own `body.cip179` object in the Info action's CIP-108 anchor. Nor does it
  use the draft CIP-204 (*Holder Answers on Governance Actions*, *Proposed*, pull request #1277,
  created 2026-09-24), in which ADA holders answer Yes, No or Abstain on governance actions with
  their stake keys (metadata label 1695); it is a possible alternative venue for a personhood tally.
  How the personhood layer would attach to these (for example, attested authors of CIP-185
  addendums, or one counted CIP-204 answer per nullifier) was not evaluated.
* **No end-user client.** Holder secrets (`K`, the holder key, the PHC) are files managed by `pop`,
  and each vote loads the 72 MB proving key and proves: 5.9–13.4 s per `pop vote prepare` in
  the five SPEC v1.2 demo runs on the 10-core Apple M4 used here, shared with other jobs
  (`demo/README.md`). Wallet integration (CIP-30 `signTx` with
  `partialSign` for relayed votes) and proving on phones were not evaluated.

### 7.1 Requirements for a TRL5 pilot

From §6–7:
1. A multi-party setup ceremony with a published, verifiable transcript (§6 "Trusted setup").
2. An audit of `issuer_registry` and `pop_attest`, and a published list of accepted deployments.
3. At least one real issuer with an applicant-validation process, durable `identifier → P_U` records
   and key-rotation proofs (SPEC §3.1); with several issuers, disjoint populations or a cross-issuer
   uniqueness mechanism (Sybil model 0, §6).
4. Revocation in the circuit (SPEC §4), hence a new verifying key and verifier.
5. A holder wallet or app: storage of `K` and the PHC, local proving with the 72 MB proving key,
   CIP-30 partial signing.
6. A relayer service that follows SPEC §7.
7. A tally data source that states transaction validity and serves raw auxiliary data or
   transaction CBOR (SPEC §8 rule 1).
8. A public-testnet deployment (TLS endpoints, no faucet; `pop` is devnet-oriented).
9. A decision on personhood for DReps (§7) and an outcome rule agreed with the pilot venue
   (SPEC §8 rule 7).
10. Stakeholder validation with the pilot venue (the memo's next steps 1–3), outside this repository.

## 8. Corrections to zkbk documentation found during this work

Found in the zkbk fork at commit `6b52cb5` and corrected there on 2026-10-03, in the fork's
compatibility note (`docs/cardano-compatibility.md`, a working document that is not part of the
fork's published history) and in a doc comment on `circuit_setup()` (fork commit `a303de4`):
* The note quoted 283,531 constraints, 3 public inputs and a 536-byte verifying key for ShowVRC; the
  current circuit has 277,730 constraints, 5 public inputs and a 632-byte verifying key (research
  probe, `research-probe/zkbk-probe/out/constraints.txt`; also printed by the fork's own test
  `show_vrc_bls12_381`, re-run on 2026-10-03).
* The note estimated on-chain verification at ≈1.2×10⁹ CPU; on Plutus V3 it is ≈2.5×10⁹ for 5 inputs
  (2,539,016,652 measured with a real ShowVRC proof, `../onchain/COSTS.md` §3), because `e(α,β)`
  cannot be precomputed and every key point is decompressed on each run.
* The note said the ShowVRC circuit still used the linear Pedersen-CRH PRF; it uses the DDH PRF.
* `fp-snark/tests/common/show_vrc.rs::circuit_setup()` seeds the Groth16 setup with a fixed value, so
  its trapdoor is public (a forged proof was produced: `research-probe/zkbk-probe/src/bin/forge.rs`,
  `out/forge.txt`); fine for a test, never for deployment.

## 9. References

* [CGLMPS26] A. R. Choudhuri, S. Garg, K. Lee, H. Montgomery, G. V. Policharla, R. Sinha, *A
  Cryptographic Framework for Proof of Personhood*, Cryptology ePrint Archive 2026/333.
* zkbk fork: <https://github.com/etairi/zkbk>, branch `bls12-381-credentials`, commit
  `6b52cb5659c1440b0cfc319cfbea40ae2dc7f3d9` (the crates expect it at `../zkbk`; the branch head
  `a303de4` adds only a doc comment in a test file); upstream
  github.com/LF-Decentralized-Trust-labs/zkbk.
* [Gro16] J. Groth, *On the Size of Pairing-Based Non-interactive Arguments*, EUROCRYPT 2016
  (ePrint 2016/260).
* [BFS16] M. Bellare, G. Fuchsbauer, A. Scafuro, *NIZKs with an Untrusted CRS: Security in the Face
  of Parameter Subversion*, ASIACRYPT 2016 (ePrint 2016/372).
* [ABLZ17] B. Abdolmaleki, K. Baghery, H. Lipmaa, M. Zając, *A Subversion-Resistant SNARK*,
  ASIACRYPT 2017 (ePrint 2017/599).
* [Fuc18] G. Fuchsbauer, *Subversion-Zero-Knowledge SNARKs*, PKC 2018 (ePrint 2017/587).
* CIP-179 *On-Chain Surveys and Polls* (Proposed), cardano-foundation/CIPs, commit 5af1ccf6.
* CIP-1694, CIP-100, CIP-108, CIP-0381 (BLS12-381 builtins).
