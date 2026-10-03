# Personhood-gated CIP-179 surveys: protocol specification (PoC v1.2)

Status: **normative for this repository**. Every component (Rust prover, Aiken validators,
transaction builders, tally) MUST follow this document byte for byte. When code and this
document disagree, one of them is a bug. Changes since v1 are listed in §9 and §10.

Design rules:
1. Implement the proof-of-personhood (PoP) construction of [CGLMPS26] (ePrint 2026/333) as
   instantiated by the zkbk fork (<https://github.com/etairi/zkbk>, branch `bls12-381-credentials`,
   commit `6b52cb5`, checked out at `../zkbk`; crate `fp-snark`: Groth16/BLS12-381, Schnorr/Jubjub,
   Pedersen-hash Merkle tree, DDH PRF). Change it **only where Plutus verification or per-poll voting requires
   it**; every change is listed in §1.2.
2. Stay inside CIP-179 v5. Persons respond with the existing **Keyholder** role (4) and
   credential proof **mechanism A** (`required_signers`) using a fresh key per survey.
   Personhood is an **eligibility attestation** for that key, verified on-chain by a Plutus
   script; the tally counts at most one attested key per nullifier. The only addition to the
   CIP-179 wire format is one OPTIONAL survey-definition key (9) that anchors the accepted
   issuers; CIP-179's own versioning rule makes that backward-compatible, so `spec_version`
   stays 5.

Notation: `‖` concatenation; `B256` = BLAKE2b-256; `B512` = BLAKE2b-512; `LEk(n)` / `BEk(n)` =
k-byte little/big-endian encoding of a non-negative integer; `int_le(b)` = integer whose
little-endian encoding is `b`; `b[0..k)` = the first `k` bytes of `b`; `D = 86 400 000` ms per
day; `day(t) = ⌊t / D⌋` for a POSIX time `t` in ms.

```
q  = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001   BLS12-381 Fr = Jubjub base field
ℓ  = 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7   Jubjub prime-order subgroup
Jubjub: a·x² + y² = 1 + d·x²·y² over F_q, a = −1,
        d = −10240/10241 mod q = 0x2a9318e74bfa2b48f5fd9207e6bd7fd4292d7f6d37579d2601065fd6d6343eb1, cofactor 8
g  = 7   (quadratic non-residue mod q; checked: 7^((q−1)/2) ≡ −1)
```
`q`, `ℓ` and `d` are checked against the arkworks 0.5 constants and in Python; `d` is a non-square
and `−1` a square mod `q` (so the Edwards addition law is complete).

## 1. Components

| Component | Where | Role |
|---|---|---|
| Issuer | `pop issuer …` | zkbk Schnorr/Jubjub key; validates applicants (mock PAV oracle: one PRF key per real-world identifier); signs personhood credentials (PHCs). |
| Issuer registry | Aiken `issuer_registry` (mint + spend) | On-chain root of trust: one UTxO per issuer entry, holding the entry NFT and an inline `IssuerDatum` whose `H(ipk)` the script verifies at registration (§6.1). |
| Holder / voter | `pop holder …`, `pop vote …` | PRF key `K`, holder Schnorr key, PHC; a fresh Cardano payment key `kh` per survey; produces the Groth16 attestation proof. |
| Attestation verifier | Aiken `pop_attest` (withdraw + publish) | Derives the public inputs (incl. `H(ctx)` from hints) and verifies the Groth16 proof with the BLS12-381 builtins; requires the attested key to sign. Invoked by a withdrawal from its reward account. |
| Survey | CIP-179 label-17 metadata | Ordinary v5 definition; OPTIONAL key 9 anchors the accepted issuers (§7). |
| Relayer | `pop relay …` | Builds and pays for vote transactions; the voter co-signs as `kh`, so the voter's funded wallet never appears. |
| Tally | `pop tally` | CIP-179 v5 validation + the personhood eligibility rule (§8). |

### 1.1 Correspondence with the paper

The vote transaction is the paper's VRC issuance in a context (Fig. 3, `IssueVRC`/`L_VRC`):
context `ctx` = the survey, statement `st` = "my voting key for this survey is `kh`", the vouch =
the holder's Schnorr signature on `st` under the certified holder key, the context-specific key
`k_{U,ctx}` = the nullifier, the issuer-specific pseudonym `k_U = PRF_K(ipk)` = a hidden certified
attribute, and the predicate `f` = "adult and not expired on `today`". The nullifier is
`PRF_K(ctx)` as in `L_VRC` and the zkbk fork's ShowVRC (Fig. 3 `IssueVRC` step 4 writes `PRF_K(ipk ‖ ctx)`;
the paper is inconsistent here). Without `ipk`, a holder who reuses `K` across accepted issuers
gets one nullifier per survey.

### 1.2 Changes relative to the zkbk fork's ShowVRC circuit (`fp-snark/tests/common/show_vrc.rs`)

| the fork's ShowVRC | here | why |
|---|---|---|
| context is a circuit constant; `PRF_K(ctx)` uses the fixed base `H(CONTEXT)` | `H(ctx)` is a **public input** (two coordinates) evaluated with `ddh::constraints::evaluate_input_base`, exactly like `H(ipk)` | one circuit and one verifying key must serve every poll |
| `H(x)` = `ddh::hash_to_curve` (BLAKE2b-512) | `H(ctx)` and `H(ipk)` = `hash_to_curve_b256` (§2.2): the same algorithm with BLAKE2b-512 replaced by two BLAKE2b-256 calls | Plutus has BLAKE2b-256 but no BLAKE2b-512 and no Jubjub arithmetic. The verifier checks `H(ctx)` from hints on every attestation, and the registry checks `H(ipk)` from hints at registration. A base other than the true hash gives every holder extra nullifiers (demonstrated with real proofs), so neither may be left to tooling |
| predicates on `Date` leaves against constants (`SHOW_DATE`) | `adult_since ≤ today ≤ expiry` on `UInt{32}` day-number leaves against the public input `today` | a check relative to the day of voting; `UInt` parsing costs 5 constraints vs 3,442 for `Date` (measured on zkbk's ShowVRC schema by the research probe, `research-probe/zkbk-probe/out/constraints.txt`; not re-measured for this circuit), keeping the circuit under 2¹⁸ (256,611 constraints, measured) |
| 5 openings (pk, pseudonym, citizenship, dob, occupation) | 4 openings (pk, pseudonym, adult_since, expiry) | only what the predicate needs |
| statement = BLAKE2s of a string | statement = digest of `(survey_ref, kh)` (§5.1), computed on-chain | binds the attestation to the survey and the voting key |
| `circuit_setup()` uses a fixed seed (its trapdoor is recomputable; a forged proof was demonstrated) | setup with OS randomness, toxic waste discarded | soundness |

Unchanged: issuer Schnorr signature on `schema_id ‖ root`, holder Schnorr signature on the
statement, Pedersen-hash Merkle tree with canonical self-describing leaves, openings pinned to
their schema position, `parse_leaf`, `KeyVar` (252 bits shared by both PRF evaluations), DDH PRF
with x-coordinate outputs, Groth16 over BLS12-381.

## 2. Primitives

### 2.1 Domain tags (ASCII bytes)

| Name | Value | Used for |
|---|---|---|
| `T_H2C` | `CIP179-POP/ddh/hash-to-curve-b256/v1` | §2.2 |
| `T_CTX` | `CIP179-POP/ctx/survey/v1` | `H(ctx)` input |
| `T_IPK` | `CIP179-POP/ipk/v1` | `H(ipk)` input |
| `T_STMT` | `CIP179-POP/statement/v1` | statement |
| `T_ASSET` | `CIP179-POP/issuer/v1` | registry NFT asset name |
| `T_AUTH` | `CIP179-POP/registry-auth/v1` | issuer authorization of a registry entry |
| `T_POK` | `CIP179-POP/issue-pok/v1` | π_PRF |
| `T_POK_PK` | `CIP179-POP/issue-pok-pk/v1` | π_pk |

### 2.2 `hash_to_curve_b256(input)`

Identical to zkbk `ddh::hash_to_curve` except for how the 64-byte digest is produced:
```
for counter = 0, 1, 2, …:
    pre = LE8(len(input)) ‖ input ‖ LE4(counter)
    dig = B256(T_H2C ‖ 0x00 ‖ pre) ‖ B256(T_H2C ‖ 0x01 ‖ pre)        -- 64 bytes
    y = int_le(dig[0..63)) mod q                                       -- 504 bits: negligible bias
    greatest = dig[63] & 1
    u = (y² − 1) · (1 + d·y²)⁻¹                                        -- = x², from a·x² + y² = 1 + d·x²·y²
    if u is a square:
        x = 0 if u = 0, else the square root r of u with (r > (q−1)/2) == (greatest == 1)
                                                                       -- arkworks get_point_from_y_unchecked
        P = [8]·(x, y)                                                 -- clear_cofactor
        if P ≠ (0, 1): return P
```
`1 + d·y² ≠ 0` for every `y` because `−1/d` is a non-square.

**Verification from hints (on-chain).** `H2CHint = (counter, skips, x, x2, y2, x4, y4, x8, y8)` with
`len(skips) = counter`. The verifier recomputes `y_c`, `greatest_c` for `c = 0..counter` and checks,
all arithmetic mod q:
* every skipped `c < counter`: `y_c² ≡ 1`, or else `skips[c]² · (1 + d·y_c²) ≡ g · (y_c² − 1)`
  (with `g` a non-residue this proves `u_c` is a non-residue). Only `skips[c]² mod q` matters;
  provers SHOULD use the root `≤ (q−1)/2`, and decoders reduce `skips[c]` mod `q`;
* the chosen counter: `0 < x < q`, `x² · (1 + d·y²) ≡ y² − 1`, `(x > (q−1)/2) == greatest`;
* three doublings `(x,y) → (x2,y2) → (x4,y4) → (x8,y8)`, each `(X,Y) → (X',Y')` checked by
  `X'·(a·X² + Y²) ≡ 2·X·Y` and `Y'·(2 − a·X² − Y²) ≡ Y² − a·X²` with `0 ≤ X', Y' < q`
  (denominators are non-zero for every curve point because `d` is a non-square);
* `(x8, y8) ≠ (0, 1)`; output `H = (x8, y8)`;
* `counter ≤ 32` (bounds cost; the honest counter exceeds it with probability ≈ 2⁻³³).

Security-critical: the skip proofs and the root-sign check make `H` unique. With the other root the
point is `−H`, and `x([K]·(−H)) = q − x([K]·H)` would be a second valid nullifier.

Liveness only: a candidate that is a small-order point with `y² ≠ 1` (`y = 0` or one of the
order-8 points) is skipped by the native algorithm but cannot be proven skipped; 3 of the `q` values
of `y` give such a point, so the probability is `3/q ≈ 2⁻²⁵³` per counter. The same limits apply to
`H(ipk)` at registration (an issuer key whose hint would exceed them cannot be registered; key
generation discards such keys).

### 2.3 Encodings

* Field element as public input / datum / redeemer integer: canonical integer in `[0, q)`. Every
  public input a script takes from a redeemer or datum MUST be range-checked
  (`bls12_381_G1_scalarMul` reduces mod q, so `v + q` would verify identically).
* Field element as bytes (nullifier in JSON/CLI output): `BE32(v)`.
* BLS12-381 points: ZCash/IETF compressed, 48 B (G1) / 96 B (G2): arkworks `serialize_compressed`,
  Plutus `bls12_381_G1_uncompress`/`G2_uncompress` (verified identical).
* Plutus Data byte strings longer than 64 B use indefinite-length chunked encoding.
* `circuit_id = B256(alpha ‖ beta ‖ gamma ‖ delta ‖ BE2(n) ‖ ic_0 ‖ … ‖ ic_n)`, compressed points,
  `n` = number of public inputs.
* `encode_public_key(pk)` = first 32 bytes of zkbk `utils::serialize(pk)` = `LE32(pk.x)`.
* `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))`; `H(ctx)` per §5.1.

## 3. Personhood credential (PHC)

zkbk `CredentialSchema`, id `PHCADA01` (8 ASCII bytes), exactly 8 attributes (Merkle depth 3):

| idx | name | type | in the proof |
|---|---|---|---|
| 0 | `pk` | Bytes{32}: `encode_public_key(holder Schnorr pk)` | opened: holder signature key |
| 1 | `pseudonym` | Bytes{32}: `LE32(x([K]·H(ipk)))` | opened: equals the in-circuit DDH output |
| 2 | `name` | String{max_len 24} | hidden |
| 3 | `date_of_birth` | Date | hidden |
| 4 | `citizenship` | Enum{cardinality 4} | hidden |
| 5 | `adult_since` | UInt{bits 32}: day number on which the holder turns 18 (issuer-derived from the verified date of birth; 29 Feb → 1 Mar; clamped to 0) | opened: `≤ today` |
| 6 | `expiry` | UInt{bits 32}: last valid day number | opened: `≥ today` |
| 7 | `revocation_id` | UInt{bits 64}: issuer-assigned, `≥ 1` | reserved for paper §5.4 revocation (not in v1) |

Merkle parameters: `JZVectorCommitmentParams::<MT>::trusted_setup(&mut ChaCha8Rng::from_seed([0u8; 32]))`
as the first draw (identical to ShowVRC; transparent, no trapdoor). Schnorr parameters:
`Schnorr::setup` (Jubjub generator, no salt). The issuer signs `schema_id ‖ utils::serialize(root)`
(zkbk `issuer_message`).

### 3.1 Issuance (paper Fig. 3 IssuePHC; §9.1 Schnorr instantiation)

1. Holder: `K ←$ Z_ℓ` (`ddh::keygen`), holder Schnorr key pair, `P_U = [K]·H(ipk)`, `k_U = x(P_U)`.
2. Holder → issuer: `P_U`, `pk_U`, requested attributes, real-world identifier evidence, and two
   proofs (`enc` = `utils::serialize`, uncompressed `x ‖ y`):
   * `π_PRF = (R, s)`: `R = [ρ]·H(ipk)`,
     `c = int_le(B512(T_POK ‖ enc(ipk) ‖ enc(H(ipk)) ‖ enc(P_U) ‖ enc(pk_U) ‖ enc(R))) mod ℓ`,
     `s = ρ + c·K mod ℓ`; verification `[s]·H(ipk) = R + [c]·P_U`.
   * `π_pk`: a zkbk Schnorr signature under `sk_U` on
     `T_POK_PK ‖ enc(ipk) ‖ enc(P_U) ‖ enc(pk_U)` (the paper's `NIZK_pk`; a Schnorr signature is a
     proof of knowledge of `sk_U` in the random-oracle model).
3. Issuer: `P_U` and `pk_U` are non-identity points of the prime-order subgroup; verify `π_PRF` and
   `π_pk`; run the PAV oracle (mock: see below); assign `revocation_id`, `adult_since`, `expiry`;
   persist the PAV state; then deliver the signed credential.

**One PRF key per identifier (Sybil model 0).** The issuer records `identifier → (P_U, revocation_id)`.
A request for a known identifier is accepted only as a **renewal**: the same `P_U` (hence the same `K`
and the same nullifiers), a new `expiry`. A different `P_U` for a known identifier is refused. Issuer
key rotation produces a new `H(ipk')`; old and new entries MUST NOT be listed in the same policy
unless the issuer proved the same `K` (a Chaum–Pedersen equality of `log_{H(ipk)} P_U` and
`log_{H(ipk')} P_U'`; not implemented in v1).

**Registry authorization.** For each registry entry it controls, the issuer publishes in the datum's
`info` field the zkbk Schnorr signature (64 bytes, `s LE32 ‖ e`) under its key on
`T_AUTH ‖ asset_name ‖ admin`. A signature is valid only if `ipk` is a point of the prime-order
subgroup other than the identity, `s < ℓ`, and the zkbk Schnorr verification holds (under a key of
small order anyone can make zkbk Schnorr signatures). The signed message never changes over the
entry's life, so a valid signature in any version of the datum stays valid. The authorization proves
control of `ipk`, not that the issuer is trustworthy; trust in issuers is the survey creator's choice.

## 4. Revocation (phase 2; not in circuit v1)

Paper §5.4: `revocation_id` attribute + non-membership in the issuer's public revocation list inside
`f`, the list root published in the issuer datum (`revocation_root`, 0 until then). v1 credentials
already carry the attribute, so the credential format will not change. v1 lifecycle = `expiry`.

## 5. Attestation statement

### 5.1 Definitions

* `survey_ref = (survey_tx_id: 32 B, survey_index < 65536)`; `kh` = 28-byte Cardano payment key hash.
* `ctx_bytes = T_CTX ‖ survey_tx_id ‖ BE2(survey_index)`; `H(ctx) = hash_to_curve_b256(ctx_bytes)`.
* `statement = int_le(B256(T_STMT ‖ survey_tx_id ‖ BE2(survey_index) ‖ kh)[0..31))` (248 bits).
* `nullifier = x([K]·H(ctx))`.
* `today` = a day number.

### 5.2 Public inputs (Groth16 order = allocation order)

| # | value | on-chain source |
|---|---|---|
| 0 | `ipk.x` | issuer datum |
| 1 | `statement` | computed from the redeemer's `survey_ref` and `voter` |
| 2 | `nullifier` | redeemer, range-checked |
| 3, 4 | `H(ipk).x`, `H(ipk).y` | issuer datum (verified by the registry at registration) |
| 5, 6 | `H(ctx).x`, `H(ctx).y` | derived from `survey_ref` with hints (§2.2) |
| 7 | `today` | redeemer, `< 2³²`, checked against the validity interval (§6.2) |

### 5.3 Constraints (zkbk ShowCircuit with the §1.2 changes)

1. Openings of leaves 0, 1, 5, 6, each pinned with `generate_constraints_at_position`, one common
   root, each parsed with `parse_leaf`.
2. Issuer Schnorr verify (zkbk gadget) of `schema_id ‖ root` under a key whose x-coordinate equals
   input 0; schema-id bytes constant.
3. Holder Schnorr verify of `LE32(statement)` (zkbk `encode_statement`) under a key whose
   x-coordinate equals leaf 0.
4. `KeyVar` K; `x([K]·(input 3, input 4))` equals leaf 1 (bytes).
5. `x([K]·(input 5, input 6))` equals input 2.
6. `today` (input 7) < 2³²; `today − adult_since` and `expiry − today` each decompose into 32 bits.

## 6. On-chain (Plutus V3, Aiken v1.1.24, stdlib v4.0.0)

### 6.1 `issuer_registry` (mint + spend, unparameterized)

Policy id = script hash = payment credential of the registry address.
```
IssuerDatum   = Constr 0 [ ipk_x : Int, ipk_y : Int, prf_base_x : Int, prf_base_y : Int,
                           revocation_root : Int, admin : ByteArray(28), info : ByteArray ]
RegistryMint  = Register { seed : OutputReference, prf_hint : H2CHint }   -- Constr 0
              | Retire                                                    -- Constr 1
RegistrySpend = Update | Close                                            -- Constr 0 | Constr 1
```
* **Register**: `seed` is spent; exactly one token of this policy is minted, asset name
  `B256(T_ASSET ‖ seed.transaction_id ‖ BE2(seed.output_index))`; exactly one output carries it,
  alone (no other token of this policy), without a reference script, at an address whose payment
  credential is this script, with an inline datum that decodes as `IssuerDatum` with
  * all integers in `[0, q)`, `len(admin) = 28`, `admin` signing the transaction;
  * `(ipk_x, ipk_y)` on the Jubjub curve and **not of small order**: `ipk_x ≠ 0`, `ipk_y ≠ 0`,
    `ipk_x² + ipk_y² ≢ 0 (mod q)` — for a curve point this holds exactly when `[8]·ipk ≠ O`
    (`x = 0`: the identity and the order-2 point; `y = 0`: the order-4 points; `x² + y² = 0`: the
    order-8 points);
  * `(prf_base_x, prf_base_y) = verify_hint(T_IPK ‖ LE32(ipk_x), prf_hint)` (§2.2).
* **Retire** (mint): only burns of this policy.
* **Update** (spend): the input carries a registry NFT and its datum's `admin` signs; exactly one
  output at this script's payment credential carries the same NFT alone, without a reference
  script, with an inline `IssuerDatum` whose `ipk_x, ipk_y, prf_base_x, prf_base_y, admin` are
  unchanged and `revocation_root ∈ [0, q)`.
* **Close** (spend): `admin` signs and the NFT is burned.
* Spending an output that carries no registry NFT is allowed (junk cannot be locked forever).

The chain guarantees `prf_base = H(ipk)` for every entry, so copycat entries carrying an honest
`ipk` give the same nullifiers as the honest entry. The small-order exclusion is a soundness rule:
the circuit binds only `ipk.x` (input 0) and its issuer key is a witness forced into the prime-order
subgroup, where `x = 0` is the identity, under which anyone can sign; an entry with `ipk_x = 0`
would let anyone forge credentials for any number of PRF keys. (The other small-order points admit
no attestation at all, because no subgroup point has their `x`.) Mixed-order keys `ipk = P_ℓ + T`
(prime-order part `P_ℓ ≠ O`, torsion part `T ≠ O`) are accepted and harmless: if `T` has order 4 or 8,
no prime-order point has `x(ipk)` and the circuit is unsatisfiable; if `T = (0, −1)`, then
`x(ipk) = x(−P_ℓ)`, so the circuit's key is `−P_ℓ` and `H(ipk) = H(−P_ℓ)` (it depends only on `x`):
the entry behaves exactly like an entry for `−P_ℓ`, and attesting under it needs signatures under
`−P_ℓ`. In particular the twin `(x, −y) = −P + (0, −1)` of an honest key `P` has the same `x` as `P`,
hence the same `H(ipk)`, the same circuit key and identical attestations. Registration is still permissionless and does not
bind `admin` to `ipk`: a squatted entry's admin could close it, or (phase 2) control its revocation
root. Hence the `info` authorization (§3.1) checked by tooling (§8).

### 6.2 `pop_attest` (withdraw + publish), parameters `registry_policy : PolicyId`, `vk : VerifyingKey`

```
VerifyingKey = Constr 0 [ alpha : ByteArray(48), beta : ByteArray(96), gamma : ByteArray(96),
                          delta : ByteArray(96), ic : List<ByteArray(48)> ]          -- len(ic) = 9
H2CHint      = Constr 0 [ counter : Int, skips : List<Int>, x : Int,
                          x2 : Int, y2 : Int, x4 : Int, y4 : Int, x8 : Int, y8 : Int ]
Attestation  = Constr 0 [ survey_tx_id : ByteArray(32), survey_index : Int,
                          issuer : ByteArray(32),        -- registry NFT asset name
                          voter : ByteArray(28),         -- kh
                          today : Int, nullifier : Int, h2c : H2CHint,
                          proof_a : ByteArray(48), proof_b : ByteArray(96), proof_c : ByteArray(48) ]
Redeemer     = List<Attestation>                         -- non-empty
```
`withdraw` succeeds iff the list is non-empty and for every entry:
1. some reference input holds the token `(registry_policy, issuer)` and an inline `IssuerDatum`;
2. lengths as declared; `0 ≤ survey_index < 65536`; `0 ≤ nullifier < q`; `0 ≤ today < 2³²`;
   datum integers `< q`;
3. `voter ∈ extra_signatories`;
4. the validity interval has finite bounds with `lower ≥ today·D` and `upper ≤ (today+1)·D`
   (`upper < (today+1)·D` if the upper bound is inclusive; Conway translates `invalid_hereafter`
   to an exclusive bound);
5. `H(ctx)` verifies from the hints (§2.2);
6. Groth16: `e(A,B) = e(α,β)·e(vk_x,γ)·e(C,δ)` with `vk_x = ic₀ + Σ xᵢ·icᵢ₊₁` over §5.2.

The verifying-key points are decompressed and `e(α,β)` is computed once per script run; measured
cost ≈ 1.02×10⁹ + 2.03×10⁹ per attestation CPU (+≈ 9.6×10⁶ per skipped hint counter), so at most
4 attestations fit in one transaction (`onchain/COSTS.md`).

The withdrawal amount is not checked (third parties can make the reward balance non-zero, e.g. by
naming the account as a proposal's deposit-return account; builders withdraw the exact balance,
which then goes to whoever builds the vote transaction — harmless). `publish` accepts only `RegisterCredential` (one-time registration,
2 ADA deposit) and rejects every other certificate (unregistration would let anyone disable the
verifier and take the deposit). Any other purpose fails.

## 7. CIP-179 usage (label 17, `spec_version` 5)

* Definitions: ordinary v5 maps plus OPTIONAL key 9:
  ```
  personhood_policy = [ script_hash,       ; pop_attest script hash (the verifier)
                        bytes .size 32,    ; circuit_id of the verifying key it embeds
                        [+ issuer_ref],    ; accepted registry entries
                        uint ]             ; sybil_model; 0 = the accepted issuers jointly certify at
                                           ;   most one PRF key per person (renewals and rotations
                                           ;   included, §3.1)
  issuer_ref = [ bytes .size 28, bytes .size 32 ]   ; registry policy id, NFT asset name
  ```
  Key 9 is meaningful only if `eligible_roles` contains 4 (Keyholder). An `issuer_ref` names a
  registry entry, not an issuer key.
* Person responses: ordinary v5 Keyholder responses: `2 => 4`, `3 => [0, kh]`, mechanism A (`kh` in
  `required_signers`). The attestation for `(survey_ref, kh)` is normally in the same transaction (a
  `pop_attest` withdrawal); it MAY be in any valid transaction after the survey definition, up to
  `end_epoch`.
* Relayed transactions. A transaction carrying a person's response, with or without an attestation,
  has a finite upper validity bound (`invalid_hereafter`) at most a short TTL (600 slots in the PoC)
  after it is built and not after the first slot of epoch `end_epoch + 1`. The voter co-signs no
  other, checks that the attestation is the redeemer of `pop_attest`'s own withdrawal and that the
  withdrawal is the account's balance, and makes no new response for the survey while a co-signed one
  can still be included. Otherwise whoever holds a co-signed transaction could submit it after a newer
  one and choose which answer counts (CIP-179 counts the latest response per credential, and §8 rule 3
  binds the latest attestation).
* Info-action link (CIP-108 anchor `body.cip179`) as in CIP-179; `end_epoch` = proposal epoch +
  `govActionLifetime`. To make the epoch deterministic, the proposal transaction's
  `invalid_hereafter` SHOULD be the first slot of the next epoch. `cardano-cli conway transaction
  build` downloads and hash-checks proposal anchors and refuses `file://` URLs, so an anchor must be
  reachable over HTTP(S) or IPFS when the action is built.

## 8. Tally rules

**Accepted deployment.** A tally is configured with a trusted deployment
`(VK, pop_attest template, R)`: a verifying key from a setup it trusts, the published `pop_attest`
script before parameter application, and `R` = the hash of the published `issuer_registry` script.
Key 9 of a survey is applied only if, in this order, it is well formed (§7), `eligible_roles`
contains 4, `sybil_model` = 0, the tally is configured with a deployment (fail closed),
`script_hash` = the hash of the template applied to `(R, VK)`, `circuit_id = circuit_id(VK)`, every
`issuer_ref` has policy id `R`, and no listed entry breaks a `Register` datum rule (rule 5).
Otherwise the report says "personhood not applicable: " followed by the first condition that fails
(for the last four, "unaccepted deployment" and every difference) and shows no personhood tally.

Per survey `S` with an accepted key 9:
1. Only transactions with `is_valid = true` are considered. (Yaci Store's `invalid` flag is not
   reliable on the devnet; use the ledger view from Ogmios, where a failed-script transaction
   spends its collaterals. A transaction whose validity the data source does not state is skipped and
   the tally reported incomplete; label-17 bytes from an indexer are used only if they reproduce the
   transaction's auxiliary-data hash.)
2. An **attestation** is an `Attestation` entry `e` in the `pop_attest` withdraw redeemer of a valid
   transaction that comes after `S`'s definition in chain order `(slot, tx_index)`, with
   `(e.survey_tx_id, e.survey_index) = S`, `(R, e.issuer)` ∈ the policy's issuers, and epoch ≤
   `end_epoch`. The ledger guarantees the proof verified, `voter` signed, and the referenced
   registry entry was well formed. An entry closed later keeps its earlier attestations. The
   `pop_attest` redeemer is found by resolving the withdraw redeemer pointer through the ledger's
   order of the withdrawals map (reward accounts ordered by network, then credential, script hashes
   before key hashes), or by an indexer's per-redeemer script hash.
3. For each nullifier, the **latest** attestation (chain order: slot, tx index in block, entry index)
   binds its `voter`; those voters are the **eligible keys**.
4. Keyholder responses to `S` are validated as in CIP-179 v5 (answers, mechanism A, epoch, latest
   valid response per `(survey_ref, 4, credential)`); a response counts in the personhood tally
   iff its credential is `[0, kh]` with `kh` eligible. Each nullifier yields at most one eligible
   key, so each nullifier contributes at most one counted response; one per person holds under
   `sybil_model = 0`, honest issuers and an honest Groth16 setup (whoever knows the setup's
   trapdoor can attest arbitrary nullifiers).
5. For each listed issuer entry, the report shows whether `info` carries a valid authorization
   signature by `ipk` (§3.1). Survey creators SHOULD list only authorized entries. A listed entry
   whose `IssuerDatum` breaks a datum rule of `Register` (§6.1) — an integer outside `[0, q)`,
   `len(admin) ≠ 28`, `ipk` off the curve or of small order, or `prf_base ≠ H(ipk)` — means the
   registry is not the reference one: the deployment is not accepted. (The reference registry
   admits no such datum: `Update` keeps the checked fields, and the small-order rule holds since
   v1.2.) The rules are checked on the entry's latest inline datum on chain; every datum of a
   reference entry gives the same result, so a closed entry is judged by its last one. `ipk_x = 0`
   is always such a violation, whatever the data source reports: on the curve it is of small order,
   off the curve it fails the curve rule. A key outside the prime-order subgroup that is not of
   small order satisfies §6.1: it does not make the deployment unaccepted, and attestations under
   it count (§6.1 explains why that is harmless). (A latest datum that does not decode as
   `IssuerDatum` at all is reported, not refused; the reference registry cannot produce one.)
   `pop tally` checks the latest inline datum of every registry entry it finds on chain; the
   `cip179` crate on its own refuses an entry with `ipk_x = 0` and any violation its data source
   reports, and counts an entry its data source did not check like any listed entry.
6. Other roles (e.g. DReps) are tallied exactly as in CIP-179 v5 and reported separately.
7. **Outcome** (a reporting rule of this PoC; CIP-179 leaves aggregation to downstream tools). For
   each question, per role and for the personhood tally, the report gives the number of abstentions
   (counted responses that omit the question, CIP-179's abstain semantics) and an aggregate of the
   counted answers that depends on the question type: the count per option for single-choice and
   multi-select questions (for multi-select also the number of empty selections); the first
   preferences per option and the count of each distinct ranking for rankings; per option the total
   points, the number of allocators and the mean over the answering responses for points
   allocation; per option the sum, the number of raters and the mean rating for ratings; minimum,
   maximum, sum, mean, median and the count of each value for numeric ranges; each distinct value
   with its count for custom questions. A sealed survey's answers are not decrypted, so its report
   has no per-question results. The report applies no quorum, threshold or weighting, and never
   merges the personhood tally with the stake-weighted DRep result that `pop tally` reports beside
   it (the latest ledger vote of each DRep on the linked Info action, weighted by the node's DRep
   stake distribution of the current epoch; a DRep missing from that distribution counts 0, and the
   report notes it and marks the result incomplete). A report is *Provisional* until the current
   epoch passes `end_epoch` (roles re-verified at the current epoch, or at `end_epoch` if the
   current epoch is unknown) and *Final* from epoch `end_epoch + 1` (roles re-verified at
   `end_epoch`); a configured current epoch earlier than the epoch of the latest input transaction
   is raised to that epoch. For the demo's single-choice question (options Yes, No, Abstain), the
   demo reads the outcome of each tally as whichever of Yes and No has strictly more counted
   responses (for the stake-weighted result, more stake); the Abstain option and abstentions do not
   enter the comparison, and equal counts, two zeros included, are not an outcome
   (`demo/lib/check_report.py`).

## 9. Changes since v1

* `H(ipk)` now uses `hash_to_curve_b256` with tag `T_IPK`, verified by the registry at registration
  (`Register` gains `prf_hint`; the circuit and verifying key are unchanged). Reason: a registry
  entry with a crafted base (e.g. `−H(ipk)`) let every holder of an honest issuer produce a second
  nullifier; this was demonstrated with real proofs during review.
* Registry outputs: NFT alone, no reference script, `ipk` on the curve.
* Issuance: `π_pk` (the paper's `NIZK_pk`), renewal = same `P_U`, persist-then-deliver, `info`
  authorization signature.
* Tally: accepted-deployment check, attestation after the definition, authorization reporting.
* §2.2 clarifications (u = 0, skip witness convention, 2⁻³³, small-order liveness note).

## 10. Changes since v1.1

* `issuer_registry` Register rejects issuer keys of small order (`ipk_x ≠ 0`, `ipk_y ≠ 0`,
  `ipk_x² + ipk_y² ≢ 0`). Reason: with `ipk_x = 0` the circuit's issuer key is the identity, under
  which anyone can sign, so an entry with such a key let anyone forge credentials (found by review;
  pop-core's off-chain checks already refused such keys, but SPEC v1.1 counted their attestations).
* §3.1 states when a registry authorization is valid; §6.1 explains the small-order and twin cases.
* §7: relayed-transaction validity bound (TTL, `end_epoch`) and co-signing rules; proposal timing and
  anchor reachability.
* §8: fail-closed handling of unstated validity and unverifiable indexer metadata; how to locate the
  `pop_attest` redeemer; registries violating §6.1 invalidate the deployment.
* §2.2: the small-order liveness probability is `3/q ≈ 2⁻²⁵³` (v1.1 said ≈ 2⁻²⁵⁰, a loose bound) and
  also applies to `H(ipk)`.
* Text-only clarifications made after v1.2 was implemented (no change to code, scripts or
  encodings): §8 "Accepted deployment" lists every condition under which the v1.2 tally applies
  key 9; §8 rule 4 names the honest Groth16 setup among the assumptions of one response per
  person; §8 rule 5 lists every `Register` datum rule whose violation makes a deployment
  unaccepted, as the v1.2 tally does, and says which datum is checked and by whom; §8 rule 7
  states, per question type, the outcome reporting the tally already did; design rule 1 cites zkbk
  by repository and commit.
