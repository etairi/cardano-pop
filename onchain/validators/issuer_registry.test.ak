//// Handler tests of `issuer_registry` (SPEC v1.2 §6.1) on hand-built transactions. Each negative
//// test changes one thing in a passing baseline. The registry entry is the simulated scenario's
//// issuer (the zkbk ShowVRC key with its `H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk_x))`);
//// validators/e2e.test.ak registers pop-core's real vector.

use aiken/collection/list
use cardano/address.{Script}
use cardano/assets
use cardano/script_context.{ScriptContext, Withdrawing}
use cardano/transaction.{
  DatumHash, InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}
use issuer_registry
use pop/constants.{q}
use pop/fixtures.{RegisterCase}
use pop/h2c
use pop/registry
use pop/testkit
use pop/types.{Close, H2CHint, IssuerDatum, Register, Retire, Update}

const policy = testkit.registry_hash

const seed =
  OutputReference {
    transaction_id: fixtures.sim_seed_tx_id,
    output_index: fixtures.sim_seed_index,
  }

/// `B256(T_ASSET ‖ seed)` (checked against the Python reference in registry.test.ak).
const name = fixtures.sim_issuer

const datum: IssuerDatum = fixtures.sim_issuer_datum

const admin = fixtures.sim_issuer_datum.admin

/// The Register redeemer of the fixture entry: its seed and the hint of its `H(ipk)`.
const register = Register { seed, prf_hint: fixtures.sim_issuer_prf_hint }

/// A datum as the spend handler receives it (`Option<Data>`).
fn present(d: Data) -> Option<Data> {
  Some(d)
}

fn mint(redeemer, tx: Transaction) -> Bool {
  issuer_registry.issuer_registry.mint(redeemer, policy, tx)
}

fn spend(
  d: Option<Data>,
  redeemer,
  own_ref: OutputReference,
  tx: Transaction,
) -> Bool {
  issuer_registry.issuer_registry.spend(d, redeemer, own_ref, tx)
}

// ----------------------------------------------------------------------------- Register

fn register_tx(out: Output) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [testkit.wallet_input(seed)],
    outputs: [out],
    mint: assets.from_asset(policy, name, 1),
    extra_signatories: [admin],
  }
}

fn nft_output(d: Data) -> Output {
  testkit.registry_output(policy, name, d)
}

test register_ok() {
  mint(register, register_tx(nft_output(datum)))
}

test register_bad_name() fail {
  let tx = Transaction {
    ..register_tx(testkit.registry_output(policy, "issuer", datum)),
    mint: assets.from_asset(policy, "issuer", 1),
  }
  mint(register, tx)
}

test register_seed_not_spent() fail {
  let tx = Transaction {
    ..register_tx(nft_output(datum)),
    inputs: [testkit.wallet_input(testkit.out_ref(0x1, 0))],
  }
  mint(register, tx)
}

test register_no_signer() fail {
  mint(
    register,
    Transaction { ..register_tx(nft_output(datum)), extra_signatories: [] },
  )
}

test register_other_signer() fail {
  mint(
    register,
    Transaction {
      ..register_tx(nft_output(datum)),
      extra_signatories: [testkit.wallet_key],
    },
  )
}

test register_datum_int_out_of_range() fail {
  mint(
    register,
    register_tx(
      nft_output(IssuerDatum { ..datum, prf_base_y: datum.prf_base_y + q }),
    ),
  )
}

test register_negative_revocation_root() fail {
  mint(
    register,
    register_tx(nft_output(IssuerDatum { ..datum, revocation_root: -1 })),
  )
}

test register_admin_wrong_length() fail {
  // a 27-byte admin that does sign
  let short = #"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
  mint(
    register,
    Transaction {
      ..register_tx(nft_output(IssuerDatum { ..datum, admin: short })),
      extra_signatories: [short],
    },
  )
}

test register_malformed_datum() fail {
  mint(register, register_tx(nft_output(42)))
}

test register_datum_hash_instead_of_inline() fail {
  let out = Output {
    ..nft_output(datum),
    datum: DatumHash(
      #"0000000000000000000000000000000000000000000000000000000000000000",
    ),
  }
  mint(register, register_tx(out))
}

test register_nft_to_wallet() fail {
  let out = Output {
    ..nft_output(datum),
    address: address.from_verification_key(testkit.wallet_key),
  }
  mint(register, register_tx(out))
}

test register_two_tokens() fail {
  let tx = Transaction {
    ..register_tx(nft_output(datum)),
    mint: assets.merge(
      assets.from_asset(policy, name, 1),
      assets.from_asset(policy, "extra", 1),
    ),
  }
  mint(register, tx)
}

/// The new NFT locked in the same output as another entry's NFT (spent from its registry UTxO):
/// a registry UTxO must hold exactly one NFT (README, "Implementation choices").
test register_next_to_existing_nft() fail {
  let out = Output {
    ..nft_output(datum),
    value: assets.merge(
      nft_output(datum).value,
      assets.from_asset(policy, other_name, 1),
    ),
  }
  mint(
    register,
    Transaction {
      ..register_tx(out),
      inputs: [testkit.wallet_input(seed), other_registry_utxo()],
    },
  )
}

/// A reference script on the registry output would be paid for by every vote transaction that
/// references it (Conway reference-script fee); Register and Update forbid it.
test register_with_reference_script() fail {
  let out = Output { ..nft_output(datum), reference_script: Some(some_script) }
  mint(register, register_tx(out))
}

test register_quantity_two() fail {
  let out = Output {
    ..nft_output(datum),
    value: assets.merge(
      assets.from_lovelace(2_000_000),
      assets.from_asset(policy, name, 2),
    ),
  }
  mint(
    register,
    Transaction { ..register_tx(out), mint: assets.from_asset(policy, name, 2) },
  )
}

// ----------------------------------------------------------------------------- Register: H(ipk), ipk
// SPEC v1.2 §6.1: `(ipk_x, ipk_y)` on Jubjub and not of small order, and
// `(prf_base_x, prf_base_y)` is what `prf_hint` verifies to for `T_IPK ‖ LE32(ipk_x)`. The cases
// come from scripts/gen_fixtures.py (`register_negatives`, `small_order_cases`,
// `accepted_ipk_cases`), where the Python mirror confirms the check each one fails, or that it
// passes them all. As above, `register_case(c)` is `True` exactly when the handler accepts, so
// each `fail` test below fails if the handler accepts its case (an Aiken `fail` test also passes
// on `False`).

/// The fixture entry as a `RegisterCase` (its true `ipk`, `H(ipk)` and hint).
const honest_case =
  RegisterCase {
    ipk_x: datum.ipk_x,
    ipk_y: datum.ipk_y,
    prf_base_x: datum.prf_base_x,
    prf_base_y: datum.prf_base_y,
    prf_hint: fixtures.sim_issuer_prf_hint,
  }

/// The fixture datum with the `ipk` and `prf_base` of `c`.
fn case_datum(c: RegisterCase) -> IssuerDatum {
  IssuerDatum {
    ..datum,
    ipk_x: c.ipk_x,
    ipk_y: c.ipk_y,
    prf_base_x: c.prf_base_x,
    prf_base_y: c.prf_base_y,
  }
}

/// The Register transaction of `case_datum(c)` with redeemer `Register { seed, prf_hint: c.prf_hint }`
/// run through the mint handler: `True` iff accepted (halts when the hint does not verify).
fn register_case(c: RegisterCase) -> Bool {
  mint(
    Register { seed, prf_hint: c.prf_hint },
    register_tx(nft_output(case_datum(c))),
  )
}

test register_case_baseline_is_accepted() {
  // also guards the `fail` tests below: `register_case` is `True` for the honest case
  register_case(honest_case)
}

/// The copycat base `−H(ipk)` with the honest hint: the hint verifies, to `H(ipk)`. Accepting it
/// would give every holder of this issuer the second nullifier `q − N` (SPEC §9).
test register_prf_base_minus_h() fail {
  register_case(fixtures.reg_neg_minus_h)
}

/// `−H(ipk)` with a hint that is consistent for the other square root: only the `greatest` check
/// of the hint rejects it (see `register_minus_h_hint_fails_only_the_root_choice`).
test register_prf_base_minus_h_other_root_hint() fail {
  register_case(fixtures.reg_neg_minus_h_other_root_hint)
}

/// `[2]·H(ipk)`, a point of the prime-order subgroup: an in-circuit subgroup check would not
/// catch it; accepting it would give a third nullifier.
test register_prf_base_double_h() fail {
  register_case(fixtures.reg_neg_double_h)
}

/// `H` of another key with the honest hint (which verifies to this key's `H(ipk)`) ...
test register_prf_base_of_another_key() fail {
  register_case(fixtures.reg_neg_other_key_h)
}

/// ... and with the other key's own hint, which does not verify for `T_IPK ‖ LE32(ipk_x)`.
test register_prf_base_of_another_key_with_its_hint() fail {
  register_case(fixtures.reg_neg_other_key_h_with_its_hint)
}

/// A hint that skips the honest counter with a fake skip value and lands on a later valid point,
/// a base `≠ H(ipk)` (the attack the skip proofs exist for).
test register_prf_base_skip_valid_counter() fail {
  register_case(fixtures.reg_neg_skip_valid_counter)
}

/// The honest base with a broken doubling in the hint.
test register_bad_hint() fail {
  register_case(fixtures.reg_neg_x2_off_by_one)
}

/// `(ipk_x, ipk_y + 1)`: off the curve, with the true `H(ipk)` and hint (`H(ipk)` depends on
/// `ipk_x` only), so only the curve check rejects it.
test register_ipk_off_curve() fail {
  register_case(fixtures.reg_neg_off_curve_ipk)
}

/// `True` iff `h2c.verify` accepts `hint` for `input`: its checks in its order, without halting.
fn hint_verifies(input: ByteArray, hint: H2CHint) -> Bool {
  let body = h2c.prefix(input)
  if h2c.shape_ok(hint) && h2c.skips_ok(body, hint.skips, 0) {
    let dig = h2c.digest(body, hint.counter)
    let y = h2c.y_of(dig)
    and {
      h2c.root_ok(y, h2c.greatest_of(dig), hint.x),
      h2c.cleared_ok(hint.x, y, hint),
    }
  } else {
    False
  }
}

/// The first datum check of `register_ok`, in its order, that case `c` fails: "range",
/// "on_curve", "small_order" (`ipk` is of small order), "hint" (the hint does not verify),
/// "prf_base" (it verifies to another point), or "none".
fn first_failed_register_check(c: RegisterCase) -> ByteArray {
  let d = case_datum(c)
  if !registry.datum_ok(d) {
    "range"
  } else if !registry.on_curve(d.ipk_x, d.ipk_y) {
    "on_curve"
  } else if !registry.not_small_order(d.ipk_x, d.ipk_y) {
    "small_order"
  } else if !hint_verifies(registry.ipk_input(d.ipk_x), c.prf_hint) {
    "hint"
  } else if !registry.prf_base_ok(d, c.prf_hint) {
    "prf_base"
  } else {
    "none"
  }
}

/// Each case is rejected by the check it was built to violate (the `fail` tests only show that
/// the handler rejects it), and the cases the handler accepts pass every check. The admin
/// signature, the seed and the NFT output are those of the accepted baseline in every case.
test register_cases_fail_at_the_intended_check() {
  list.all(
    [
      (honest_case, "none"),
      (fixtures.reg_neg_minus_h, "prf_base"),
      (fixtures.reg_neg_minus_h_other_root_hint, "hint"),
      (fixtures.reg_neg_double_h, "prf_base"),
      (fixtures.reg_neg_other_key_h, "prf_base"),
      (fixtures.reg_neg_other_key_h_with_its_hint, "hint"),
      (fixtures.reg_neg_skip_valid_counter, "hint"),
      (fixtures.reg_neg_x2_off_by_one, "hint"),
      (fixtures.reg_neg_off_curve_ipk, "on_curve"),
      (fixtures.reg_small_order_identity, "small_order"),
      (fixtures.reg_small_order_order2, "small_order"),
      (fixtures.reg_small_order_order4_i, "small_order"),
      (fixtures.reg_small_order_order4_minus_i, "small_order"),
      (fixtures.reg_small_order_order8_pp, "small_order"),
      (fixtures.reg_small_order_order8_pm, "small_order"),
      (fixtures.reg_small_order_order8_mp, "small_order"),
      (fixtures.reg_small_order_order8_mm, "small_order"),
      (fixtures.reg_ok_prime_order, "none"),
      (fixtures.reg_ok_twin, "none"),
      (fixtures.reg_ok_mixed_order4, "none"),
      (fixtures.reg_ok_mixed_order8, "none"),
    ],
    fn(case) {
      let (c, check) = case
      first_failed_register_check(c) == check
    },
  )
}

/// The off-curve case passes every other check: in range, the hint verifies to its `prf_base`.
test register_off_curve_ipk_fails_only_the_curve_check() {
  let c = fixtures.reg_neg_off_curve_ipk
  let d = case_datum(c)
  and {
    registry.datum_ok(d),
    !registry.on_curve(d.ipk_x, d.ipk_y),
    registry.on_curve(d.ipk_x, datum.ipk_y),
    d.ipk_x == datum.ipk_x,
    registry.prf_base_ok(d, c.prf_hint),
  }
}

/// The other-root hint passes every check of `h2c.verify` except the choice of the square root,
/// and its output is `−H(ipk)`.
test register_minus_h_hint_fails_only_the_root_choice() {
  let c = fixtures.reg_neg_minus_h_other_root_hint
  let h = c.prf_hint
  let body = h2c.prefix(registry.ipk_input(datum.ipk_x))
  let dig = h2c.digest(body, h.counter)
  let y = h2c.y_of(dig)
  and {
    (c.prf_base_x, c.prf_base_y) == (q - datum.prf_base_x, datum.prf_base_y),
    (h.x8, h.y8) == (c.prf_base_x, c.prf_base_y),
    h2c.shape_ok(h),
    h2c.skips_ok(body, h.skips, 0),
    h2c.cleared_ok(h.x, y, h),
    !h2c.root_ok(y, h2c.greatest_of(dig), h.x),
    h2c.root_ok(y, !h2c.greatest_of(dig), h.x),
  }
}

// ----------------------------------------------------------------------------- Register: small order
// SPEC v1.2 §6.1: Register rejects an `ipk` of small order: `ipk_x ≠ 0`, `ipk_y ≠ 0` and
// `ipk_x² + ipk_y² ≢ 0 (mod q)`, which for a curve point means `[8]·ipk ≠ O`. Under the identity
// anyone can forge zkbk Schnorr signatures (`[s]·G + [e]·O = [s]·G`), hence credentials and
// attestations. `(0, −1)` has the same `ipk_x`, and the circuit binds only `ipk.x` and forces its
// issuer key into the prime-order subgroup, where `x = 0` is the identity: the same forgeries work
// under it. The other 6 points of small order admit no attestation, but Register refuses all 8:
// one test per point of the 8-torsion, each with its true `H(ipk)` and hint, so that the
// small-order check alone rejects it (`small_order_cases_fail_only_that_check`).

test register_rejects_the_identity_as_ipk() fail {
  register_case(fixtures.reg_small_order_identity)
}

test register_rejects_ipk_of_order_2() fail {
  register_case(fixtures.reg_small_order_order2)
}

test register_rejects_ipk_of_order_4_i() fail {
  register_case(fixtures.reg_small_order_order4_i)
}

test register_rejects_ipk_of_order_4_minus_i() fail {
  register_case(fixtures.reg_small_order_order4_minus_i)
}

test register_rejects_ipk_of_order_8_pp() fail {
  register_case(fixtures.reg_small_order_order8_pp)
}

test register_rejects_ipk_of_order_8_pm() fail {
  register_case(fixtures.reg_small_order_order8_pm)
}

test register_rejects_ipk_of_order_8_mp() fail {
  register_case(fixtures.reg_small_order_order8_mp)
}

test register_rejects_ipk_of_order_8_mm() fail {
  register_case(fixtures.reg_small_order_order8_mm)
}

/// The 8 cases are 8 distinct curve points (the 8-torsion: gen_fixtures.py checks `[8]·P = O`
/// and each order); each is in range and its hint verifies to its `prf_base`, so `not_small_order`
/// is the only Register datum check it fails. The identity case is `(0, 1)` itself.
test small_order_cases_fail_only_that_check() {
  let points = list.map(
    fixtures.reg_small_order_cases,
    fn(oc) { (oc.2nd.ipk_x, oc.2nd.ipk_y) },
  )
  and {
    list.length(list.unique(points)) == 8,
    list.map(fixtures.reg_small_order_cases, fn(oc) { oc.1st }) == [
      1, 2, 4, 4, 8, 8, 8, 8,
    ],
    (
      fixtures.reg_small_order_identity.ipk_x,
      fixtures.reg_small_order_identity.ipk_y,
    ) == (0, 1),
    list.all(
      fixtures.reg_small_order_cases,
      fn(oc) {
        let c = oc.2nd
        let d = case_datum(c)
        and {
          registry.datum_ok(d),
          registry.on_curve(d.ipk_x, d.ipk_y),
          !registry.not_small_order(d.ipk_x, d.ipk_y),
          registry.prf_base_ok(d, c.prf_hint),
        }
      },
    ),
  }
}

// SPEC v1.2 §6.1: keys that are not of small order pass, also outside the prime-order subgroup.
// They are harmless: with a torsion part of order 4 or 8 no subgroup point has their `x`, so no
// attestation can name them, and the twin `(x, −y) = −P + (0, −1)` of an honest key `P` has `P`'s
// `x`, hence `P`'s `H(ipk)` and the same attestations. Orders checked in gen_fixtures.py.

/// Another honest key, of prime order `ℓ` (`H(ipk)` hint counter 3).
test register_accepts_another_prime_order_ipk() {
  register_case(fixtures.reg_ok_prime_order)
}

/// The twin `(x, −y)` of the fixture key, of order `2·ℓ`: the same `ipk_x`, hence the same
/// `H(ipk)` and hint as the fixture key.
test register_accepts_the_twin_of_an_honest_ipk() {
  let c = fixtures.reg_ok_twin
  and {
    (c.ipk_x, c.ipk_y) == (datum.ipk_x, q - datum.ipk_y),
    (c.prf_base_x, c.prf_base_y) == (datum.prf_base_x, datum.prf_base_y),
    c.prf_hint == fixtures.sim_issuer_prf_hint,
    register_case(c),
  }
}

/// The fixture key plus the order-4 point `(√−1, 0)`: order `4·ℓ`.
test register_accepts_a_mixed_order_ipk_with_order_4_torsion() {
  register_case(fixtures.reg_ok_mixed_order4)
}

/// The fixture key plus an order-8 point: order `8·ℓ` (`H(ipk)` hint counter 5).
test register_accepts_a_mixed_order_ipk_with_order_8_torsion() {
  register_case(fixtures.reg_ok_mixed_order8)
}

// ----------------------------------------------------------------------------- Retire

test retire_burn_ok() {
  mint(
    Retire,
    Transaction {
      ..transaction.placeholder,
      mint: assets.from_asset(policy, name, -1),
    },
  )
}

test retire_cannot_mint() fail {
  mint(
    Retire,
    Transaction {
      ..transaction.placeholder,
      mint: assets.from_asset(policy, name, 1),
    },
  )
}

// ----------------------------------------------------------------------------- Update

const registry_ref = testkit.out_ref(0xaa, 0)

/// The asset name of a second registry entry (any 32 bytes: the spend handler does not re-derive
/// names), whose UTxO sits at `other_ref`.
const other_name: ByteArray =
  #"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"

const other_ref = testkit.out_ref(0xab, 1)

/// A script hash for reference-script tests.
const some_script: ByteArray =
  #"5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c"

/// The second entry, with the same datum (same issuer keys and admin) as the first.
fn other_registry_utxo() -> Input {
  Input {
    output_reference: other_ref,
    output: testkit.registry_output(policy, other_name, datum),
  }
}

fn registry_utxo() -> Input {
  testkit.registry_input(policy, name, datum)
}

fn update_tx(out: Output, signers: List<ByteArray>) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [registry_utxo(), testkit.wallet_input(testkit.out_ref(0xee, 0))],
    outputs: [out],
    extra_signatories: signers,
  }
}

const new_datum: IssuerDatum =
  IssuerDatum { ..datum, revocation_root: 7, info: "updated" }

test update_ok() {
  spend(
    present(datum),
    Update,
    registry_ref,
    update_tx(nft_output(new_datum), [admin]),
  )
}

test update_unchanged_ok() {
  spend(
    present(datum),
    Update,
    registry_ref,
    update_tx(nft_output(datum), [admin]),
  )
}

test update_changes_ipk() fail {
  spend(
    present(datum),
    Update,
    registry_ref,
    update_tx(nft_output(IssuerDatum { ..new_datum, ipk_x: 1 }), [admin]),
  )
}

test update_changes_prf_base() fail {
  spend(
    present(datum),
    Update,
    registry_ref,
    update_tx(nft_output(IssuerDatum { ..new_datum, prf_base_x: 1 }), [admin]),
  )
}

test update_changes_admin() fail {
  spend(
    present(datum),
    Update,
    registry_ref,
    update_tx(
      nft_output(IssuerDatum { ..new_datum, admin: testkit.wallet_key }),
      [admin, testkit.wallet_key],
    ),
  )
}

test update_revocation_root_out_of_range() fail {
  spend(
    present(datum),
    Update,
    registry_ref,
    update_tx(
      nft_output(IssuerDatum { ..new_datum, revocation_root: q }),
      [admin],
    ),
  )
}

test update_no_signer() fail {
  spend(
    present(datum),
    Update,
    registry_ref,
    update_tx(nft_output(new_datum), []),
  )
}

test update_nft_leaves_script() fail {
  let out = Output {
    ..nft_output(new_datum),
    address: address.from_verification_key(testkit.wallet_key),
  }
  spend(present(datum), Update, registry_ref, update_tx(out, [admin]))
}

test update_no_inline_datum() fail {
  let out = Output { ..nft_output(new_datum), datum: NoDatum }
  spend(present(datum), Update, registry_ref, update_tx(out, [admin]))
}

test update_malformed_datum() fail {
  spend(
    present(datum),
    Update,
    registry_ref,
    update_tx(nft_output(#"00"), [admin]),
  )
}

test update_nft_burned() fail {
  // Update must re-lock the NFT; burning it is Close
  let tx = Transaction {
    ..update_tx(testkit.wallet_input(testkit.out_ref(0xee, 1)).output, [admin]),
    mint: assets.from_asset(policy, name, -1),
  }
  spend(present(datum), Update, registry_ref, tx)
}

test update_adds_reference_script() fail {
  let out = Output {
    ..nft_output(new_datum),
    reference_script: Some(some_script),
  }
  spend(present(datum), Update, registry_ref, update_tx(out, [admin]))
}

/// One output at the registry holding both entries' NFTs, with a datum both old datums accept.
fn merged_output() -> Output {
  Output {
    ..nft_output(new_datum),
    value: assets.merge(
      nft_output(new_datum).value,
      assets.from_asset(policy, other_name, 1),
    ),
  }
}

fn merge_tx() -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [
      registry_utxo(),
      other_registry_utxo(),
      testkit.wallet_input(testkit.out_ref(0xee, 0)),
    ],
    outputs: [merged_output()],
    extra_signatories: [admin],
  }
}

/// Two registry entries with equal immutable fields updated into one output: that output could
/// never be spent again (the spend handler rejects a UTxO with two NFTs), so both Updates fail.
test update_merging_two_entries_first() fail {
  spend(present(datum), Update, registry_ref, merge_tx())
}

test update_merging_two_entries_second() fail {
  spend(present(datum), Update, other_ref, merge_tx())
}

/// ... and only the "NFT alone" rule rejects the merge: everything else about the merged
/// output is what Update accepts.
test merged_output_fails_only_the_alone_rule() {
  let out = merged_output()
  let expected: Data = new_datum
  and {
    out.address.payment_credential == Script(policy),
    out.datum == InlineDatum(expected),
    out.reference_script == None,
    registry.update_ok(datum, new_datum),
    !registry.only_nft(out.value, policy, name),
    !registry.only_nft(out.value, policy, other_name),
    registry.only_nft(nft_output(new_datum).value, policy, name),
  }
}

test update_missing_datum() fail {
  spend(None, Update, registry_ref, update_tx(nft_output(new_datum), [admin]))
}

// ----------------------------------------------------------------------------- Close

fn close_tx(signers: List<ByteArray>) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [registry_utxo(), testkit.wallet_input(testkit.out_ref(0xee, 0))],
    outputs: [],
    mint: assets.from_asset(policy, name, -1),
    extra_signatories: signers,
  }
}

test close_ok() {
  let tx = close_tx([admin])
  and {
    spend(present(datum), Close, registry_ref, tx),
    // the same transaction runs the mint handler with Retire
    mint(Retire, tx),
  }
}

test close_no_signer() fail {
  spend(present(datum), Close, registry_ref, close_tx([]))
}

test close_without_burn() fail {
  let tx = Transaction {
    ..close_tx([admin]),
    mint: assets.zero,
    outputs: [testkit.registry_output(policy, name, datum)],
  }
  spend(present(datum), Close, registry_ref, tx)
}

// ----------------------------------------------------------------------------- junk

fn junk_input(value: assets.Assets, d) -> Input {
  Input {
    output_reference: testkit.out_ref(0x99, 4),
    output: Output {
      address: address.from_script(policy),
      value,
      datum: d,
      reference_script: None,
    },
  }
}

test junk_spend_without_signature() {
  let junk = junk_input(assets.from_lovelace(3_000_000), NoDatum)
  spend(
    None,
    Update,
    junk.output_reference,
    Transaction { ..transaction.placeholder, inputs: [junk] },
  )
}

test junk_with_other_tokens_and_datum() {
  let junk = junk_input(
    assets.merge(
      assets.from_lovelace(3_000_000),
      assets.from_asset(testkit.wallet_key, "spam", 1000),
    ),
    InlineDatum(datum),
  )
  spend(
    present(datum),
    Close,
    junk.output_reference,
    Transaction { ..transaction.placeholder, inputs: [junk] },
  )
}

// ----------------------------------------------------------------------------- other purposes

test other_purpose_fails() fail {
  issuer_registry.issuer_registry.else(
    ScriptContext {
      transaction: transaction.placeholder,
      redeemer: Update,
      info: Withdrawing(Script(policy)),
    },
  )
}
