#!/usr/bin/env python3
"""Generates the Aiken test fixtures `lib/pop/fixtures.ak` and the JSON vectors in `vectors/`.

    python3 scripts/gen_fixtures.py && ~/.aiken/bin/aiken fmt

Deterministic (no randomness). Sources:
  * `h2c_ref.py`: independent reference of hash_to_curve_b256, its hints, ctx bytes, statement
    digests, registry asset names, the H(ipk) input and the 8-torsion of Jubjub (SPEC v1.2 §2.2,
    §2.3, §5.1, §6.1);
  * `vectors/show_vrc_groth16_vectors.json`: a real arkworks Groth16 proof of zkbk's ShowVRC
    circuit (5 public inputs), copied from the research probe (docs/research-probe/zkbk-probe/out,
    sha256 a2fd9834…);
  * `g16sim.py`: a TEST-ONLY 8-input verifying key with known trapdoor and simulated proofs, so
    the complete `pop_attest` path can be exercised before the attestation circuit exists.

Outputs:
  * lib/pop/fixtures.ak         constants used by the Aiken tests;
  * vectors/h2c_b256.json       h2c hints, ctx bytes, statements, asset names (cross-check with
                                pop-core's Rust implementation);
  * vectors/sim_attest.json     the simulated attestation scenario and the registry Register
                                vectors of its issuer (used by eval_ctx.py).

The real vectors of pop-core (a real Groth16 proof under the real verifying key, and the Register
vector of pop-core's sample issuer) are not generated here: lib/pop/vectors_generated.ak is a copy
of artifacts/vectors/vectors_generated.ak (README, "End-to-end tests with the real vectors").
"""
import json
import os

import g16sim
import h2c_ref as ref
import plutus_data as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
Q = ref.Q


def tag_bytes(label: str, n: int = 32) -> bytes:
    return ref.b256(b"cip179-pop/onchain/fixtures/" + label.encode())[:n]


# ------------------------------------------------------------------------------- h2c vectors
SURVEY_TX_ID = tag_bytes("survey")


def find_counters(max_index=4096, wanted=9):
    """First survey_index (for SURVEY_TX_ID) whose ctx needs counter c, for c = 0 .. wanted-1,
    plus the largest counter seen."""
    first, largest = {}, (None, -1)
    for idx in range(max_index):
        cb = ref.ctx_bytes(SURVEY_TX_ID, idx)
        h = ref.make_hint(cb)
        c = h["counter"]
        if c < wanted and c not in first:
            first[c] = idx
        if c > largest[1]:
            largest = (idx, c)
    return first, largest


def h2c_vector(name, inp):
    pt, ctr = ref.hash_to_curve(inp)
    h = ref.make_hint(inp)
    assert ref.verify_hint(inp, h) == pt and h["counter"] == ctr
    return {"name": name, "input_hex": inp.hex(), **h, "hx": pt[0], "hy": pt[1]}


def skip_valid_counter_hint(inp: bytes, base: dict) -> dict:
    """The 'skip a valid counter' attack on the honest hint `base` of `inp`: claim that the honest
    counter c yields no point (with the fake skip value base["x"]; no valid skip proof exists,
    because g*u_c is a non-residue when u_c is a non-zero square) and land on the next counter that
    yields a point, a different H(ctx) and hence a fresh nullifier. Every other part of the hint is
    honest, so only the skip proof of counter c stops it (checked here and in h2c.test.ak)."""
    c = base["counter"]
    later = c + 1
    while True:
        y, greatest = ref.candidate(ref.digest_b256(inp, later))
        u = (y * y - 1) * ref.inv(1 + ref.D * y * y) % Q
        if ref.is_square(u) and y * y % Q != 1:
            break
        later += 1
    skips = list(base["skips"]) + [base["x"]]  # no valid skip proof exists for the honest counter
    for k in range(c + 1, later):
        yk, _ = ref.candidate(ref.digest_b256(inp, k))
        uk = (yk * yk - 1) * ref.inv(1 + ref.D * yk * yk) % Q
        if yk * yk % Q == 1:
            skips.append(0)
        else:
            sk = ref.sqrt(ref.G * uk)
            skips.append(min(sk, Q - sk))
    x = ref.choose_root(ref.sqrt(u), greatest)
    x2, y2 = ref.double_formula(x, y)
    x4, y4 = ref.double_formula(x2, y2)
    x8, y8 = ref.double_formula(x4, y4)
    hint = {"counter": later, "skips": skips, "x": x, "x2": x2, "y2": y2, "x4": x4, "y4": y4,
            "x8": x8, "y8": y8}
    # The landing point is a genuine prime-order-subgroup point, different from the honest H ...
    assert (x8, y8) == ref.mul(8, (x, y)) != ref.IDENTITY and (x8, y8) != (base["x8"], base["y8"])
    assert ref.mul(ref.ELL, (x8, y8)) == ref.IDENTITY
    # ... every skip except the one of counter c is valid ...
    for k, s in enumerate(skips):
        yk, _ = ref.candidate(ref.digest_b256(inp, k))
        yy = yk * yk % Q
        valid = yy == 1 or s * s * (1 + ref.D * yy) % Q == ref.G * (yy - 1) % Q
        assert valid == (k != c), (k, c)
    # ... and the mirror of the on-chain check rejects it exactly at that skip.
    try:
        ref.verify_hint(inp, hint)
        raise AssertionError("the skip-valid-counter hint was accepted by the reference")
    except ref.HintError as e:
        assert str(e) == f"skip {c} not proven", e
    return hint


def negative_hints(base_inp: bytes, base: dict):
    """Hints for `base_inp` that the chain must reject, each differing from the honest hint in
    one respect; each is confirmed rejected by the Python mirror of the on-chain check."""
    assert base["counter"] >= 2
    c = base["counter"]
    out = {}

    def h(**kw):
        d = {k: base[k] for k in ("counter", "skips", "x", "x2", "y2", "x4", "y4", "x8", "y8")}
        d.update(kw)
        return d

    out["wrong_root"] = h(x=Q - base["x"])  # the other square root, inconsistent doublings
    # A fully consistent hint for -H: [2^k](-P) = (-x_k, y_k). Only the `greatest` check rejects
    # it; accepting it would give the nullifier x([K](-H)) = q - x([K]H), a second vote.
    out["other_root"] = h(x=Q - base["x"], x2=(Q - base["x2"]) % Q, x4=(Q - base["x4"]) % Q,
                          x8=(Q - base["x8"]) % Q)
    out["x_zero"] = h(x=0)
    out["x_plus_q"] = h(x=base["x"] + Q)
    out["x2_off_by_one"] = h(x2=(base["x2"] + 1) % Q)
    out["y4_off_by_one"] = h(y4=(base["y4"] + 1) % Q)
    out["x8_plus_q"] = h(x8=base["x8"] + Q)
    out["y8_plus_q"] = h(y8=base["y8"] + Q)
    out["skip_off_by_one"] = h(skips=[base["skips"][0] + 1] + base["skips"][1:])
    out["skips_too_short"] = h(skips=base["skips"][:-1])
    out["skips_too_long"] = h(skips=base["skips"] + [0])
    # claim the previous (non-residue) counter yields a point
    out["counter_too_low"] = h(counter=c - 1, skips=base["skips"][:-1])
    # skip the honest counter to land on a later valid point (a different "H(ctx)")
    out["skip_valid_counter"] = skip_valid_counter_hint(base_inp, base)
    # ... or leave the honest counter out of `skips` altogether (len(skips) < counter), so that it
    # is neither proven skipped nor chosen: only the length pin len(skips) = counter rejects it
    svc = out["skip_valid_counter"]
    assert svc["counter"] == c + 1, "fixture assumption: the counter after the honest one yields a point"
    out["skip_valid_counter_unproven"] = dict(svc, skips=list(base["skips"]))
    expected_reason = {"other_root": "wrong root", "skip_valid_counter": f"skip {c} not proven",
                       "skip_valid_counter_unproven": "len(skips) != counter"}
    for name, hint in out.items():
        try:
            ref.verify_hint(base_inp, hint)
        except ref.HintError as e:
            if name in expected_reason:
                assert str(e) == expected_reason[name], (name, e)
            continue
        raise AssertionError(f"negative hint {name} was accepted by the reference")
    return out


# ------------------------------------------------------------------------------- registry Register
def ipk_hash(ipk_x: int):
    """(H(ipk), its hint) for H(ipk) = hash_to_curve_b256(T_IPK || LE32(ipk_x)) (SPEC §2.3)."""
    inp = ref.ipk_input(ipk_x)
    pt, counter = ref.hash_to_curve(inp)
    hint = ref.make_hint(inp)
    assert ref.verify_hint(inp, hint) == pt and hint["counter"] == counter
    return pt, hint


def register_negatives(datum: dict, hint: dict) -> dict:
    """Register cases (SPEC §6.1) that the chain must reject, for the issuer `datum` with its
    honest H(ipk) `hint`. Each differs from the honest case in one respect; the Python mirror
    (h2c_ref.verify_hint, h2c_ref.on_curve) confirms which check rejects it. Each entry is
    {"prf_base": (x, y), "hint": H2CHint, "ipk": (x, y), "rejected_by": ...}; the datum is
    `datum` with that ipk and prf_base. `rejected_by` is "on_curve" (only the curve check fails),
    "prf_base" (the hint verifies, to another point than prf_base) or "hint: <reason>" (the hint
    does not verify; <reason> is h2c_ref.verify_hint's)."""
    ipk = (datum["ipk_x"], datum["ipk_y"])
    h = (datum["prf_base_x"], datum["prf_base_y"])
    inp = ref.ipk_input(ipk[0])
    out = {}

    def case(name, rejected_by, prf_base=h, hint_=hint, ipk_=ipk):
        out[name] = {"prf_base": prf_base, "hint": hint_, "ipk": ipk_, "rejected_by": rejected_by}

    # copycat bases: the circuit would give every holder of this issuer another nullifier
    minus_h = ((Q - h[0]) % Q, h[1])
    case("minus_h", "prf_base", prf_base=minus_h)
    # ... with a hint that is consistent for the other square root: [2^k](-P) = (-x_k, y_k)
    other_root = dict(hint, x=Q - hint["x"], x2=(Q - hint["x2"]) % Q, x4=(Q - hint["x4"]) % Q,
                      x8=(Q - hint["x8"]) % Q)
    assert (other_root["x8"], other_root["y8"]) == minus_h
    case("minus_h_other_root_hint", "hint: wrong root", prf_base=minus_h, hint_=other_root)
    double_h = ref.double_formula(*h)
    assert double_h == ref.add(h, h) and ref.mul(ref.ELL, double_h) == ref.IDENTITY
    case("double_h", "prf_base", prf_base=double_h)
    # H of another key, with that key's hint (it does not verify for this ipk's input) or with
    # the honest hint (it verifies, to the honest H)
    other_ipk = ref.mul(int.from_bytes(tag_bytes("other-issuer-sk"), "little") % ref.ELL, ref.JUBJUB_GEN)
    other_h, other_hint = ipk_hash(other_ipk[0])
    assert other_h != h
    case("other_key_h", "prf_base", prf_base=other_h)
    case("other_key_h_with_its_hint", "hint: ?", prf_base=other_h, hint_=other_hint)
    # skipping H(ipk)'s counter to land on another valid point: a different base
    svc = skip_valid_counter_hint(inp, hint)
    case("skip_valid_counter", f"hint: skip {hint['counter']} not proven", prf_base=(svc["x8"], svc["y8"]),
         hint_=svc)
    # a broken doubling in the honest hint
    case("x2_off_by_one", "hint: doubling x", hint_=dict(hint, x2=(hint["x2"] + 1) % Q))
    # an ipk off the curve with the same x (so H(ipk) and the hint are the honest ones)
    off = (ipk[0], ipk[1] + 1 if ipk[1] + 1 < Q else ipk[1] - 1)
    assert not ref.on_curve(off)
    case("off_curve_ipk", "on_curve", ipk_=off)

    for name, c in out.items():
        x, y = c["ipk"]
        try:
            got, err = ref.verify_hint(ref.ipk_input(x), c["hint"]), None
        except ref.HintError as e:
            got, err = None, str(e)
        kind = c["rejected_by"]
        if kind == "on_curve":
            assert not ref.on_curve((x, y)) and got == c["prf_base"], name
        elif kind == "prf_base":
            assert ref.on_curve((x, y)) and got is not None and got != c["prf_base"], name
        else:
            assert ref.on_curve((x, y)) and err is not None, name
            if kind == "hint: ?":  # whatever check the foreign hint fails first
                c["rejected_by"] = f"hint: {err}"
            else:
                assert err == kind[len("hint: "):], (name, err)
    return out


def small_order_cases() -> dict:
    """Register cases with an ipk of small order, one per point of the 8-torsion (SPEC v1.2 §6.1:
    the chain must reject them all), each with its true H(ipk) and hint, so that the small-order
    check alone rejects it. Checked here: on the curve, [8]P = O, the stated order, distinct
    points, is_small_order, and the hint verifies to the case's prf_base (so the hint and the
    prf_base check pass)."""
    out = {}
    for name, p, order in ref.small_order_points():
        assert ref.on_curve(p) and ref.mul(8, p) == ref.IDENTITY and ref.point_order(p) == order, name
        assert ref.is_small_order(p), name
        h, hint = ipk_hash(p[0])
        assert ref.verify_hint(ref.ipk_input(p[0]), hint) == h
        out[name] = {"ipk": p, "prf_base": h, "hint": hint, "order": order, "rejected_by": "small_order"}
    assert len({c["ipk"] for c in out.values()}) == 8
    return out


def accepted_ipk_cases(datum: dict, hint: dict) -> dict:
    """Register cases the chain must accept (SPEC v1.2 §6.1), each with its true H(ipk) and hint:
    another honest key, of prime order ELL; the twin (x, -y) = -P + (0, -1) of the fixture key P
    (order 2*ELL; P's x, hence P's H(ipk) and hint); and the mixed-order keys P + T4 and P + T8
    with T4 = (i, 0) of order 4 and T8 of order 8 (orders 4*ELL and 8*ELL). None is of small
    order, and only the first lies in the prime-order subgroup: SPEC §6.1 explains why the others
    are harmless (with an order-4 or order-8 torsion part no subgroup point has their x; the twin
    behaves exactly like P)."""
    P = (datum["ipk_x"], datum["ipk_y"])
    assert ref.point_order(P) == ref.ELL
    torsion = {name: t for name, t, _ in ref.small_order_points()}
    other = ref.mul(int.from_bytes(tag_bytes("other-issuer-sk"), "little") % ref.ELL, ref.JUBJUB_GEN)
    twin = (P[0], (Q - P[1]) % Q)
    assert twin == ref.add(ref.neg(P), torsion["order2"])
    keys = {"prime_order": (other, ref.ELL), "twin": (twin, 2 * ref.ELL),
            "mixed_order4": (ref.add(P, torsion["order4_i"]), 4 * ref.ELL),
            "mixed_order8": (ref.add(P, torsion["order8_pp"]), 8 * ref.ELL)}
    out = {}
    for name, (p, order) in keys.items():
        assert ref.on_curve(p) and not ref.is_small_order(p) and ref.point_order(p) == order, name
        h, hint_ = ipk_hash(p[0])
        if name == "twin":
            assert h == (datum["prf_base_x"], datum["prf_base_y"]) and hint_ == hint
        out[name] = {"ipk": p, "prf_base": h, "hint": hint_, "order": order}
    return out


# ------------------------------------------------------------------------------- simulated scenario
TODAY = 20728  # day(2026-10-02T12:00Z) = 1790942400000 // 86400000
# zkbk ShowVRC issuer key (arkworks probe docs/research-probe/zkbk-probe/out/encodings.json), a
# prime-order Jubjub point.
ZKBK_IPK = (9495179767975474239911514838419423627925896466431279785248370545051673899174,
            5397988795713071645856417026002033692839277160924931493627830089179334388154)


def sim_scenario(counter_index):
    registry_policy = tag_bytes("registry-policy", 28)
    seed_tx, seed_idx = tag_bytes("registry-seed"), 1
    issuer = ref.registry_asset_name(seed_tx, seed_idx)
    assert ref.on_curve(ZKBK_IPK) and ref.mul(ref.ELL, ZKBK_IPK) == ref.IDENTITY
    h_ipk, prf_hint = ipk_hash(ZKBK_IPK[0])  # SPEC v1.1: H(ipk) = hash_to_curve_b256(T_IPK || LE32(ipk.x))
    datum = {"ipk_x": ZKBK_IPK[0], "ipk_y": ZKBK_IPK[1], "prf_base_x": h_ipk[0],
             "prf_base_y": h_ipk[1], "revocation_root": 0, "admin": tag_bytes("admin", 28).hex(),
             "info": b"fixture issuer (zkbk ShowVRC key)".hex()}
    seed = {"transaction_id": seed_tx.hex(), "output_index": seed_idx}
    reg_negatives = register_negatives(datum, prf_hint)
    reg_small_order = small_order_cases()
    reg_accepted = accepted_ipk_cases(datum, prf_hint)
    setup = g16sim.SimSetup(8, b"pop_attest")
    vk = setup.vk_hex()

    def prf_key(k):
        return int.from_bytes(tag_bytes(f"prf-key/{k}"), "little") % ref.ELL

    def attestation(k, idx):
        """Attestation k: voter/k, PRF key prf-key/k, survey (SURVEY_TX_ID, idx), honest hint."""
        voter = tag_bytes(f"voter/{k}", 28)
        cb = ref.ctx_bytes(SURVEY_TX_ID, idx)
        hint = ref.make_hint(cb)
        h_ctx = (hint["x8"], hint["y8"])
        nullifier = ref.mul(prf_key(k), h_ctx)[0]
        st = ref.statement(SURVEY_TX_ID, idx, voter)
        inputs = [datum["ipk_x"], st, nullifier, datum["prf_base_x"], datum["prf_base_y"],
                  h_ctx[0], h_ctx[1], TODAY]
        proof = setup.prove(inputs)
        return {
            "survey_tx_id": SURVEY_TX_ID.hex(), "survey_index": idx, "issuer": issuer.hex(),
            "voter": voter.hex(), "today": TODAY, "nullifier": nullifier, "h2c": hint,
            "proof_a": proof["a"], "proof_b": proof["b"], "proof_c": proof["c"],
            "public_inputs": inputs,
        }

    # survey indices whose H(ctx) needs counter 0, 1 and 3 hash pairs of skips. The order of the
    # `setup.prove` calls fixes the simulated proofs: new proofs are appended at the end below, so
    # that existing fixture values never change.
    attestations = [attestation(k, idx)
                    for k, idx in enumerate([counter_index[0], counter_index[1], counter_index[3]])]
    # The -H(ctx) double-vote attempt on attestation 0: hint for the other root, nullifier
    # x([K](-H)) = q - n, and a (simulated) proof that DOES verify for these public inputs. The
    # validator must reject it through the hint's `greatest` check alone.
    a = attestations[0]
    h = a["h2c"]
    neg_hint = dict(h, x=Q - h["x"], x2=(Q - h["x2"]) % Q, x4=(Q - h["x4"]) % Q, x8=(Q - h["x8"]) % Q)
    try:
        ref.verify_hint(ref.ctx_bytes(SURVEY_TX_ID, a["survey_index"]), neg_hint)
        raise AssertionError("the -H hint was accepted by the reference")
    except ref.HintError as e:
        assert str(e) == "wrong root", e
    neg_inputs = list(a["public_inputs"])
    neg_inputs[2] = (Q - a["nullifier"]) % Q
    neg_inputs[5] = neg_hint["x8"]
    neg_proof = setup.prove(neg_inputs)
    attack = dict(a, nullifier=neg_inputs[2], h2c=neg_hint, proof_a=neg_proof["a"], proof_b=neg_proof["b"],
                  proof_c=neg_proof["c"], public_inputs=neg_inputs)
    # The skip-a-valid-counter double-vote attempt on attestation 0: the hint skips the honest
    # counter (no valid skip proof exists) and lands on the next valid point H' != H(ctx); the
    # nullifier x([K]H') is fresh for the same person and survey, and the (simulated) proof DOES
    # verify for these public inputs. The validator must reject it through the skip proof alone.
    skip_hint = skip_valid_counter_hint(ref.ctx_bytes(SURVEY_TX_ID, a["survey_index"]), h)
    skip_nullifier = ref.mul(prf_key(0), (skip_hint["x8"], skip_hint["y8"]))[0]
    assert skip_nullifier not in (a["nullifier"], (Q - a["nullifier"]) % Q)
    skip_inputs = list(a["public_inputs"])
    skip_inputs[2] = skip_nullifier
    skip_inputs[5], skip_inputs[6] = skip_hint["x8"], skip_hint["y8"]
    skip_proof = setup.prove(skip_inputs)
    attack_skip = dict(a, nullifier=skip_nullifier, h2c=skip_hint, proof_a=skip_proof["a"],
                       proof_b=skip_proof["b"], proof_c=skip_proof["c"], public_inputs=skip_inputs)
    # A fourth honest attestation (counter 2) for the 4-entry transaction of COSTS.md.
    attestations.append(attestation(3, counter_index[2]))
    return {
        "WARNING": "TEST-ONLY verifying key with a known trapdoor; proofs are simulated (g16sim.py)",
        "attack_minus_h": attack,
        "attack_skip_valid_counter": attack_skip,
        "registry_policy": registry_policy.hex(),
        "registry_seed": seed,
        "issuer_datum": datum,
        "registry_register": {
            "description": "Register { seed, prf_hint } of the fixture issuer (SPEC v1.2 §6.1), cases the chain must reject (negatives; small_order: an ipk of small order, one per point of the 8-torsion) and cases it must accept although ipk is outside the prime-order subgroup (accepted: twin, mixed order; prime_order: another honest key)",
            "ipk_input": ref.ipk_input(datum["ipk_x"]).hex(),
            "prf_hint": prf_hint,
            "redeemer_cbor": pd.cbor(pd.register_redeemer(seed, prf_hint)).hex(),
            "negatives": {k: {"ipk": list(c["ipk"]), "prf_base": list(c["prf_base"]), "prf_hint": c["hint"],
                              "rejected_by": c["rejected_by"]} for k, c in reg_negatives.items()},
            "small_order": {k: {"ipk": list(c["ipk"]), "prf_base": list(c["prf_base"]), "prf_hint": c["hint"],
                                "order": c["order"], "rejected_by": c["rejected_by"]}
                            for k, c in reg_small_order.items()},
            "accepted": {k: {"ipk": list(c["ipk"]), "prf_base": list(c["prf_base"]), "prf_hint": c["hint"],
                             "order": c["order"]} for k, c in reg_accepted.items()},
        },
        "vk": vk,
        "vk_cbor": pd.cbor(pd.verifying_key(vk)).hex(),
        "attestations": attestations,
        "redeemer_cbor": pd.cbor([pd.attestation(a) for a in attestations[:1]]).hex(),
        "issuer_datum_cbor": pd.cbor(pd.issuer_datum(datum)).hex(),
    }


# ------------------------------------------------------------------------------- Aiken emitters
def ak_bytes(h: str) -> str:
    return f'#"{h}"'


def ak_hint(h: dict) -> str:
    skips = ", ".join(str(s) for s in h["skips"])
    return (f"H2CHint {{ counter: {h['counter']}, skips: [{skips}], x: {h['x']}, x2: {h['x2']}, "
            f"y2: {h['y2']}, x4: {h['x4']}, y4: {h['y4']}, x8: {h['x8']}, y8: {h['y8']} }}")


def ak_vk(vk: dict) -> str:
    ic = ", ".join(ak_bytes(p) for p in vk["ic"])
    return (f"VerifyingKey {{ alpha: {ak_bytes(vk['alpha'])}, beta: {ak_bytes(vk['beta'])}, "
            f"gamma: {ak_bytes(vk['gamma'])}, delta: {ak_bytes(vk['delta'])}, ic: [{ic}] }}")


def ak_attestation(a: dict) -> str:
    return (f"Attestation {{ survey_tx_id: {ak_bytes(a['survey_tx_id'])}, survey_index: {a['survey_index']}, "
            f"issuer: {ak_bytes(a['issuer'])}, voter: {ak_bytes(a['voter'])}, today: {a['today']}, "
            f"nullifier: {a['nullifier']}, h2c: {ak_hint(a['h2c'])}, proof_a: {ak_bytes(a['proof_a'])}, "
            f"proof_b: {ak_bytes(a['proof_b'])}, proof_c: {ak_bytes(a['proof_c'])} }}")


def ak_datum(d: dict) -> str:
    return (f"IssuerDatum {{ ipk_x: {d['ipk_x']}, ipk_y: {d['ipk_y']}, prf_base_x: {d['prf_base_x']}, "
            f"prf_base_y: {d['prf_base_y']}, revocation_root: {d['revocation_root']}, "
            f"admin: {ak_bytes(d['admin'])}, info: {ak_bytes(d['info'])} }}")


def main():
    first, (largest_idx, largest_c) = find_counters()
    assert all(c in first for c in range(4)), first
    h2c_vectors = [h2c_vector(f"survey_index_{first[c]}_counter_{c}", ref.ctx_bytes(SURVEY_TX_ID, first[c]))
                   for c in sorted(first)]
    if largest_c not in first:
        h2c_vectors.append(h2c_vector(f"survey_index_{largest_idx}_counter_{largest_c}",
                                      ref.ctx_bytes(SURVEY_TX_ID, largest_idx)))
    h2c_vectors.append(h2c_vector("empty_input", b""))
    h2c_vectors.append(h2c_vector("ascii_example_org_forum", b"example.org/forum"))
    by_counter = {v["counter"]: v for v in h2c_vectors}
    base = by_counter[3]
    negatives = negative_hints(bytes.fromhex(base["input_hex"]), base)

    statements = []
    for k, (tx, idx, kh) in enumerate([
        (SURVEY_TX_ID, 0, tag_bytes("voter/a", 28)),
        (SURVEY_TX_ID, 65535, tag_bytes("voter/b", 28)),
        (bytes(32), 0, bytes(28)),
        (bytes([0xFF]) * 32, 258, bytes([0xFF]) * 28),
    ]):
        statements.append({"survey_tx_id": tx.hex(), "survey_index": idx, "kh": kh.hex(),
                           "ctx_bytes": ref.ctx_bytes(tx, idx).hex(), "statement": ref.statement(tx, idx, kh)})
    asset_names = [{"transaction_id": tx.hex(), "output_index": i, "asset_name": ref.registry_asset_name(tx, i).hex()}
                   for tx, i in [(tag_bytes("registry-seed"), 1), (bytes(32), 0), (bytes([0xAB]) * 32, 65535)]]

    vrc = json.load(open(os.path.join(ROOT, "vectors", "show_vrc_groth16_vectors.json")))
    sim = sim_scenario(first)

    # ---- JSON vectors
    json.dump({
        "description": "hash_to_curve_b256 hints (SPEC §2.2), ctx bytes and statements (§5.1), registry asset names (§6.1); generated by onchain/scripts/gen_fixtures.py from h2c_ref.py",
        "tags": {"T_H2C": ref.T_H2C.decode(), "T_CTX": ref.T_CTX.decode(), "T_STMT": ref.T_STMT.decode(), "T_ASSET": ref.T_ASSET.decode()},
        "skip_root_convention": "skips[c] = the square root of g*u_c that is <= (q-1)/2 (0 if y_c^2 = 1); the chain accepts either root",
        "h2c": h2c_vectors,
        "statements": statements,
        "registry_asset_names": asset_names,
    }, open(os.path.join(ROOT, "vectors", "h2c_b256.json"), "w"), indent=1)
    json.dump(sim, open(os.path.join(ROOT, "vectors", "sim_attest.json"), "w"), indent=1)

    # ---- Aiken fixtures
    L = []
    w = L.append
    w("//// GENERATED by scripts/gen_fixtures.py; do not edit (regenerate, then `aiken fmt`).")
    w("////")
    w("//// Test fixtures. h2c, ctx, statement and asset-name values come from the independent Python")
    w("//// reference scripts/h2c_ref.py; `vrc5_*` is a real arkworks Groth16 proof of zkbk's ShowVRC")
    w("//// circuit (5 public inputs; vectors/show_vrc_groth16_vectors.json); `sim_*` is a TEST-ONLY")
    w("//// 8-input verifying key with a KNOWN TRAPDOOR and SIMULATED proofs (scripts/g16sim.py): it")
    w("//// exercises the pop_attest plumbing and costs, and proves nothing.")
    w("")
    w("use pop/types.{Attestation, H2CHint, IssuerDatum, VerifyingKey}")
    w("")
    w("/// An input of `hash_to_curve_b256` with its honest hint and expected output (reference loop).")
    w("pub type H2CVector {\n  name: ByteArray,\n  input: ByteArray,\n  hint: H2CHint,\n  hx: Int,\n  hy: Int,\n}")
    w("")
    w("/// A `(survey_ref, kh)` sample with its `ctx_bytes` and statement digest.")
    w("pub type StatementVector {\n  survey_tx_id: ByteArray,\n  survey_index: Int,\n  kh: ByteArray,\n  ctx: ByteArray,\n  statement: Int,\n}")
    w("")
    w("// --------------------------------------------------------------------------- hash_to_curve_b256")
    w("")
    w(f"/// `survey_tx_id` of the fixture survey (B256 of a label).")
    w(f"pub const survey_tx_id: ByteArray = {ak_bytes(SURVEY_TX_ID.hex())}")
    w("")
    names = []
    for v in h2c_vectors:
        n = f"h2c_{v['name']}"
        names.append(n)
        w(f"/// counter {v['counter']} ({len(v['skips'])} skipped)")
        w(f"pub const {n}: H2CVector = H2CVector {{ name: \"{v['name']}\", input: {ak_bytes(v['input_hex'])}, "
          f"hint: {ak_hint(v)}, hx: {v['hx']}, hy: {v['hy']} }}")
        w("")
    w(f"pub const h2c_vectors: List<H2CVector> = [{', '.join(names)}]")
    w("")
    w(f"/// Input of the negative hints below (the counter-3 vector).")
    w(f"pub const h2c_neg_input: ByteArray = {ak_bytes(base['input_hex'])}")
    w("")
    for name, hint in negatives.items():
        w(f"pub const h2c_neg_{name}: H2CHint = {ak_hint(hint)}")
        w("")
    w("// --------------------------------------------------------------------------- ctx and statement")
    w("")
    snames = []
    for k, s in enumerate(statements):
        n = f"statement_{k}"
        snames.append(n)
        w(f"pub const {n}: StatementVector = StatementVector {{ survey_tx_id: {ak_bytes(s['survey_tx_id'])}, "
          f"survey_index: {s['survey_index']}, kh: {ak_bytes(s['kh'])}, ctx: {ak_bytes(s['ctx_bytes'])}, "
          f"statement: {s['statement']} }}")
        w("")
    w(f"pub const statement_vectors: List<StatementVector> = [{', '.join(snames)}]")
    w("")
    w("/// (seed transaction id, seed output index, asset name) samples of SPEC §6.1.")
    w("pub const asset_name_vectors: List<(ByteArray, Int, ByteArray)> = [" + ", ".join(
        f"({ak_bytes(a['transaction_id'])}, {a['output_index']}, {ak_bytes(a['asset_name'])})" for a in asset_names) + "]")
    w("")
    w("// --------------------------------------------------------------------------- real 5-input proof")
    w("")
    w("/// zkbk ShowVRC (arkworks 0.5, setup seed [1;32]); inputs [ipk.x, statement, pseudonym, H(ipk).x, H(ipk).y].")
    vk5 = {"alpha": vrc["vk"]["alpha_g1"], "beta": vrc["vk"]["beta_g2"], "gamma": vrc["vk"]["gamma_g2"],
           "delta": vrc["vk"]["delta_g2"], "ic": vrc["vk"]["gamma_abc_g1"]}
    w(f"pub const vrc5_vk: VerifyingKey = {ak_vk(vk5)}")
    w("")
    for k in ("a", "b", "c"):
        w(f"pub const vrc5_proof_{k}: ByteArray = {ak_bytes(vrc['proof'][k])}")
        w("")
    w(f"pub const vrc5_inputs: List<Int> = [{', '.join(vrc['public_inputs_dec'])}]")
    w("")
    w("// --------------------------------------------------------------------------- simulated 8-input scenario")
    w("")
    w(f"/// Day of the fixture votes: day(2026-10-02T12:00Z).")
    w(f"pub const sim_today: Int = {TODAY}")
    w("")
    w(f"pub const sim_registry_policy: ByteArray = {ak_bytes(sim['registry_policy'])}")
    w("")
    w(f"/// Registry seed `(transaction_id, output_index)`; `sim_issuer` is its asset name.")
    w(f"pub const sim_seed_tx_id: ByteArray = {ak_bytes(sim['registry_seed']['transaction_id'])}")
    w("")
    w(f"pub const sim_seed_index: Int = {sim['registry_seed']['output_index']}")
    w("")
    w(f"pub const sim_issuer: ByteArray = {ak_bytes(sim['attestations'][0]['issuer'])}")
    w("")
    w(f"/// The zkbk ShowVRC issuer key ipk and H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x)) (SPEC §2.3).")
    w(f"pub const sim_issuer_datum: IssuerDatum = {ak_datum(sim['issuer_datum'])}")
    w("")
    rr = sim["registry_register"]
    w(f"/// T_IPK ‖ LE32(sim_issuer_datum.ipk_x), the input of H(ipk).")
    w(f"pub const sim_ipk_input: ByteArray = {ak_bytes(rr['ipk_input'])}")
    w("")
    w(f"/// The Register hint of H(ipk) for `sim_issuer_datum` (counter {rr['prf_hint']['counter']}).")
    w(f"pub const sim_issuer_prf_hint: H2CHint = {ak_hint(rr['prf_hint'])}")
    w("")
    w(f"/// Plutus Data CBOR of `Register {{ seed, prf_hint: sim_issuer_prf_hint }}`.")
    w(f"pub const sim_register_redeemer_cbor: ByteArray = {ak_bytes(rr['redeemer_cbor'])}")
    w("")
    w("/// A Register case the chain must reject: `sim_issuer_datum` with `ipk` and `prf_base` replaced,")
    w("/// and the hint presented for it (scripts/gen_fixtures.py `register_negatives`).")
    w("pub type RegisterCase {\n  ipk_x: Int,\n  ipk_y: Int,\n  prf_base_x: Int,\n  prf_base_y: Int,\n  prf_hint: H2CHint,\n}")
    w("")
    for name, c in rr["negatives"].items():
        w(f"/// Rejected by: {c['rejected_by']}.")
        w(f"pub const reg_neg_{name}: RegisterCase = RegisterCase {{ ipk_x: {c['ipk'][0]}, ipk_y: {c['ipk'][1]}, "
          f"prf_base_x: {c['prf_base'][0]}, prf_base_y: {c['prf_base'][1]}, prf_hint: {ak_hint(c['prf_hint'])} }}")
        w("")
    w("// SPEC v1.2 §6.1: an ipk of small order, one case per point of the 8-torsion, each with its true H(ipk)")
    w("// and hint, so that only the small-order check rejects it (gen_fixtures.py `small_order_cases`")
    w("// checks on the curve, [8]P = O and the order).")
    w("")
    so_names = []
    for name, c in rr["small_order"].items():
        so_names.append((c["order"], f"reg_small_order_{name}"))
        w(f"/// ipk of order {c['order']} ({name}); H(ipk) hint counter {c['prf_hint']['counter']}. Rejected by: small_order.")
        w(f"pub const reg_small_order_{name}: RegisterCase = RegisterCase {{ ipk_x: {c['ipk'][0]}, ipk_y: {c['ipk'][1]}, "
          f"prf_base_x: {c['prf_base'][0]}, prf_base_y: {c['prf_base'][1]}, prf_hint: {ak_hint(c['prf_hint'])} }}")
        w("")
    w("/// The 8 small-order cases above, each with the order of its ipk.")
    w("pub const reg_small_order_cases: List<(Int, RegisterCase)> = [" + ", ".join(f"({o}, {n})" for o, n in so_names) + "]")
    w("")
    w("// SPEC v1.2 §6.1: cases the chain must accept, each with its true H(ipk) and hint (gen_fixtures.py")
    w("// `accepted_ipk_cases` checks the orders): another honest key of prime order, and keys outside the")
    w("// prime-order subgroup that are not of small order: the twin (x, −y) of the fixture key P, P + T4, P + T8.")
    w("")
    ell = ref.ELL
    for name, c in rr["accepted"].items():
        cof = c["order"] // ell
        assert cof * ell == c["order"]
        what = "of prime order ℓ" if cof == 1 else f"of order {cof}·ℓ"
        w(f"/// ipk {what} ({name}); H(ipk) hint counter {c['prf_hint']['counter']}. Accepted.")
        w(f"pub const reg_ok_{name}: RegisterCase = RegisterCase {{ ipk_x: {c['ipk'][0]}, ipk_y: {c['ipk'][1]}, "
          f"prf_base_x: {c['prf_base'][0]}, prf_base_y: {c['prf_base'][1]}, prf_hint: {ak_hint(c['prf_hint'])} }}")
        w("")
    w(f"/// TEST-ONLY verifying key (known trapdoor), 8 public inputs.")
    w(f"pub const sim_vk: VerifyingKey = {ak_vk(sim['vk'])}")
    w("")
    w(f"/// Plutus Data CBOR of `sim_vk` (scripts/plutus_data.py; the `aiken blueprint apply` argument).")
    w(f"pub const sim_vk_cbor: ByteArray = {ak_bytes(sim['vk_cbor'])}")
    w("")
    w(f"/// Plutus Data CBOR of `[sim_attestation_0]` (a withdraw redeemer) and of `sim_issuer_datum`.")
    w(f"pub const sim_redeemer_cbor: ByteArray = {ak_bytes(sim['redeemer_cbor'])}")
    w("")
    w(f"pub const sim_issuer_datum_cbor: ByteArray = {ak_bytes(sim['issuer_datum_cbor'])}")
    w("")
    for k, a in enumerate(sim["attestations"]):
        w(f"/// survey index {a['survey_index']}, H(ctx) counter {a['h2c']['counter']}; simulated proof.")
        w(f"pub const sim_attestation_{k}: Attestation = {ak_attestation(a)}")
        w("")
        w(f"/// The public inputs (SPEC §5.2) the proof of `sim_attestation_{k}` was made for.")
        w(f"pub const sim_inputs_{k}: List<Int> = [{', '.join(str(x) for x in a['public_inputs'])}]")
        w("")
    w("/// The −H(ctx) double-vote attempt on `sim_attestation_0` (other-root hint, nullifier q − n) with a")
    w("/// simulated proof that verifies for its public inputs; pop_attest must reject it.")
    w(f"pub const sim_attack_minus_h: Attestation = {ak_attestation(sim['attack_minus_h'])}")
    w("")
    w(f"pub const sim_attack_minus_h_inputs: List<Int> = [{', '.join(str(x) for x in sim['attack_minus_h']['public_inputs'])}]")
    w("")
    sk = sim["attack_skip_valid_counter"]
    w(f"/// The skip-a-valid-counter double-vote attempt on `sim_attestation_0`: the hint skips the honest")
    w(f"/// counter {sim['attestations'][0]['h2c']['counter']} with a fake skip value and lands on counter {sk['h2c']['counter']}, a different")
    w(f"/// H(ctx)' with the fresh nullifier x([K]·H(ctx)'), with a simulated proof that verifies for its")
    w(f"/// public inputs; pop_attest must reject it.")
    w(f"pub const sim_attack_skip_valid_counter: Attestation = {ak_attestation(sk)}")
    w("")
    w(f"pub const sim_attack_skip_valid_counter_inputs: List<Int> = [{', '.join(str(x) for x in sk['public_inputs'])}]")
    w("")
    open(os.path.join(ROOT, "lib", "pop", "fixtures.ak"), "w").write("\n".join(L))
    print("h2c vectors:", [(v["name"], v["counter"]) for v in h2c_vectors])
    print("negative hints:", list(negatives))
    print("largest counter in 4096 survey indices:", largest_c, "at index", largest_idx)
    print("sim attestations:", [(a["survey_index"], a["h2c"]["counter"]) for a in sim["attestations"]])
    print("skip-valid-counter attack: counter", sim["attestations"][0]["h2c"]["counter"], "->",
          sim["attack_skip_valid_counter"]["h2c"]["counter"])
    print("registry Register: H(ipk) counter", sim["registry_register"]["prf_hint"]["counter"],
          "; negatives:", {k: c["rejected_by"] for k, c in sim["registry_register"]["negatives"].items()})
    print("registry Register, small order (rejected): order and H(ipk) counter",
          {k: (c["order"], c["prf_hint"]["counter"]) for k, c in sim["registry_register"]["small_order"].items()})
    print("registry Register, accepted: order / ELL and H(ipk) counter",
          {k: (c["order"] // ref.ELL, c["prf_hint"]["counter"]) for k, c in sim["registry_register"]["accepted"].items()})


if __name__ == "__main__":
    main()
