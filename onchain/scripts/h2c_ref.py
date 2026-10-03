#!/usr/bin/env python3
"""Independent reference of `hash_to_curve_b256` (docs/SPEC.md v1.2 §2.2), its on-chain hints, the
attestation statement / context encodings (SPEC §5.1), the registry's `H(ipk)` input and asset
name (SPEC §2.3, §6.1), and the small-order test of SPEC v1.2 §6.1 with the 8-torsion of Jubjub.

Plain Python integers and `hashlib` only (no third-party packages, nothing shared with the Aiken or
Rust code). This file is the oracle for the Aiken fixtures (`gen_fixtures.py` ->
`lib/pop/fixtures.ak`) and for the cross-check with pop-core's Rust implementation
(`vectors/h2c_b256.json`).

Algorithm (SPEC §2.2, identical to zkbk `ddh::hash_to_curve` except for the 64-byte digest):

    for counter = 0, 1, 2, ...:
        pre = LE8(len(input)) || input || LE4(counter)
        dig = B256(T_H2C || 0x00 || pre) || B256(T_H2C || 0x01 || pre)
        y = int_le(dig[0..63]) mod q ; greatest = dig[63] & 1
        u = (y^2 - 1) / (1 + d*y^2)                  # = x^2 on a*x^2 + y^2 = 1 + d*x^2*y^2, a = -1
        if u is a square:
            x = the root r with (r > (q-1)/2) == greatest     # arkworks get_point_from_y_unchecked
            P = [8](x, y)                                       # clear_cofactor
            if P != (0, 1): return P

`self_test()` checks the shared parts against arkworks: the same loop with zkbk's BLAKE2b-512 digest
(`digest_zkbk`) must reproduce arkworks' `ddh::hash_to_curve` outputs (values printed by the
arkworks probe `docs/research-probe/zkbk-probe/src/bin/encodings.rs`), and the curve arithmetic
must reproduce arkworks' PRF outputs x([K]·H(x)). It also reproduces one `H(ipk)` that pop-core's
Rust implementation computed (known answer for the SPEC v1.1 input `T_IPK || LE32(ipk.x)`), and
checks that the small-order test `is_small_order` (SPEC v1.2 §6.1) holds exactly on the 8-torsion.

Usage:
    h2c_ref.py selftest
    h2c_ref.py hint <input-hex>                       # JSON hint for an arbitrary input
    h2c_ref.py ctx <survey_tx_id-hex> <survey_index>  # ctx_bytes, H(ctx) and its hint
    h2c_ref.py statement <survey_tx_id-hex> <survey_index> <kh-hex>
    h2c_ref.py ipk <ipk_x>                            # T_IPK || LE32(ipk_x), H(ipk) and its hint
"""
import hashlib
import json
import sys

# ------------------------------------------------------------------------------------ constants
# SPEC preamble. Q = BLS12-381 scalar field order = Jubjub base field.
Q = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
ELL = 0x0E7DB4EA6533AFA906673B0101343B00A6682093CCC81082D0970E5ED6F72CB7  # Jubjub subgroup order
A = Q - 1  # Jubjub a = -1
D = 0x2A9318E74BFA2B48F5FD9207E6BD7FD4292D7F6D37579D2601065FD6D6343EB1  # Jubjub d = -10240/10241
G = 7  # quadratic non-residue mod Q (SPEC: g = 7)
HALF = (Q - 1) // 2
IDENTITY = (0, 1)
MAX_COUNTER = 32  # on-chain liveness limit (SPEC §2.2)

# SPEC §2.1 domain tags (ASCII)
T_H2C = b"CIP179-POP/ddh/hash-to-curve-b256/v1"
T_CTX = b"CIP179-POP/ctx/survey/v1"
T_IPK = b"CIP179-POP/ipk/v1"
T_STMT = b"CIP179-POP/statement/v1"
T_ASSET = b"CIP179-POP/issuer/v1"

# zkbk fp-snark src/prf/ddh/mod.rs HASH_TO_CURVE_DOMAIN (only for the arkworks cross-check)
ZKBK_H2C_DOMAIN = b"fp-snark/prf/ddh/hash-to-curve/v1"


def b256(data: bytes) -> bytes:
    """BLAKE2b-256 (Plutus `blake2b_256`)."""
    return hashlib.blake2b(data, digest_size=32).digest()


# ------------------------------------------------------------------------------------ F_q helpers
def inv(a: int) -> int:
    return pow(a % Q, -1, Q)


def is_square(a: int) -> bool:
    """Euler's criterion; 0 counts as a square (sqrt(0) = 0), as in arkworks `Field::sqrt`."""
    a %= Q
    return a == 0 or pow(a, HALF, Q) == 1


def sqrt(a: int):
    """A square root of `a` mod Q (Tonelli-Shanks, Q - 1 = 2^32 * t), or None for a non-residue."""
    a %= Q
    if a == 0:
        return 0
    if pow(a, HALF, Q) != 1:
        return None
    s, t = 0, Q - 1
    while t % 2 == 0:
        s, t = s + 1, t // 2
    m, c, x, b = s, pow(G, t, Q), pow(a, (t + 1) // 2, Q), pow(a, t, Q)
    while b != 1:
        i, b2 = 0, b
        while b2 != 1:
            b2, i = b2 * b2 % Q, i + 1
        e = pow(c, 1 << (m - i - 1), Q)
        x, c = x * e % Q, e * e % Q
        b, m = b * c % Q, i
    assert x * x % Q == a
    return x


# ------------------------------------------------------------------------------------ Jubjub
def on_curve(p) -> bool:
    x, y = p
    return (A * x * x + y * y - 1 - D * x * x * y * y) % Q == 0


def add(p1, p2):
    """Complete twisted Edwards addition (d non-square, a square: no exceptional cases)."""
    (x1, y1), (x2, y2) = p1, p2
    t = D * x1 * x2 * y1 * y2 % Q
    x3 = (x1 * y2 + y1 * x2) * inv(1 + t) % Q
    y3 = (y1 * y2 - A * x1 * x2) * inv(1 - t) % Q
    return (x3, y3)


def mul(k: int, p):
    r = IDENTITY
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def double_formula(x: int, y: int):
    """[2](x, y) by the inversion formula whose cross-multiplied form the chain checks (SPEC §2.2):
    x' = 2xy / (a x^2 + y^2),  y' = (y^2 - a x^2) / (2 - a x^2 - y^2)."""
    xx, yy = x * x % Q, y * y % Q
    return (2 * x * y * inv(A * xx + yy) % Q, (yy - A * xx) * inv(2 - A * xx - yy) % Q)


# ------------------------------------------------------------------------------------ digests
def digest_b256(inp: bytes, counter: int) -> bytes:
    """SPEC §2.2: B256(T_H2C || 0x00 || pre) || B256(T_H2C || 0x01 || pre)."""
    pre = len(inp).to_bytes(8, "little") + inp + counter.to_bytes(4, "little")
    return b256(T_H2C + b"\x00" + pre) + b256(T_H2C + b"\x01" + pre)


def digest_zkbk(inp: bytes, counter: int) -> bytes:
    """zkbk `ddh::hash_to_curve`: BLAKE2b-512(DOMAIN || LE8(len) || input || LE4(counter))."""
    pre = len(inp).to_bytes(8, "little") + inp + counter.to_bytes(4, "little")
    return hashlib.blake2b(ZKBK_H2C_DOMAIN + pre, digest_size=64).digest()


def candidate(dig: bytes):
    """(y, greatest) from a 64-byte digest: y = int_le(dig[0..63]) mod Q, greatest = dig[63] & 1."""
    assert len(dig) == 64
    return int.from_bytes(dig[:63], "little") % Q, dig[63] & 1


def choose_root(r: int, greatest: int) -> int:
    """arkworks `get_point_from_y_unchecked`: the larger of {r, -r} (as integers) iff greatest."""
    lo, hi = sorted((r % Q, (-r) % Q))
    return hi if greatest else lo


# ------------------------------------------------------------------------------------ hash + hint
class HintError(Exception):
    pass


def hash_to_curve(inp: bytes, digest=digest_b256):
    """Reference try-and-increment loop, written like zkbk/arkworks. Returns (point, counter)."""
    counter = 0
    while True:
        y, greatest = candidate(digest(inp, counter))
        u = (y * y - 1) * inv(1 + D * y * y) % Q
        r = sqrt(u)
        if r is not None:
            p = mul(8, (choose_root(r, greatest), y))
            if p != IDENTITY:
                assert on_curve(p) and mul(ELL, p) == IDENTITY
                return p, counter
        counter += 1


def make_hint(inp: bytes, digest=digest_b256) -> dict:
    """H2CHint (SPEC §6.2 field order) for `inp`, built independently of `hash_to_curve`.

    skips[c] for a skipped counter: 0 if y_c^2 = 1, else the square root of g*u_c that is
    <= (q-1)/2 (any root satisfies the on-chain check; this choice makes hints deterministic)."""
    skips = []
    counter = 0
    while True:
        y, greatest = candidate(digest(inp, counter))
        yy = y * y % Q
        u = (yy - 1) * inv(1 + D * yy) % Q
        if not is_square(u):
            s = sqrt(G * u)
            assert s is not None  # g * (non-residue) is a residue
            skips.append(min(s, Q - s))
        elif yy == 1:
            skips.append(0)  # candidate (0, +-1): [8]P is the identity
        else:
            x = choose_root(sqrt(u), greatest)
            x2, y2 = double_formula(x, y)
            x4, y4 = double_formula(x2, y2)
            x8, y8 = double_formula(x4, y4)
            if (x8, y8) == IDENTITY:
                # A small-order candidate with y^2 != 1 (probability ~2^-250): arkworks would skip
                # it, but SPEC §2.2 hints cannot prove that skip.
                raise HintError(f"counter {counter}: small-order candidate, no SPEC hint exists")
            assert (x8, y8) == mul(8, (x, y)), "doubling formula disagrees with the addition law"
            return {"counter": counter, "skips": skips, "x": x, "x2": x2, "y2": y2,
                    "x4": x4, "y4": y4, "x8": x8, "y8": y8}
        counter += 1


def verify_hint(inp: bytes, h: dict, digest=digest_b256, max_counter=MAX_COUNTER):
    """Python mirror of the on-chain check (SPEC §2.2); returns (x8, y8) or raises HintError."""
    def need(cond, why):
        if not cond:
            raise HintError(why)

    c = h["counter"]
    need(0 <= c <= max_counter, "counter out of range")
    need(len(h["skips"]) == c, "len(skips) != counter")
    for i, s in enumerate(h["skips"]):
        y, _ = candidate(digest(inp, i))
        yy = y * y % Q
        need(yy == 1 or s * s * (1 + D * yy) % Q == G * (yy - 1) % Q, f"skip {i} not proven")
    y, greatest = candidate(digest(inp, c))
    yy = y * y % Q
    x = h["x"]
    need(0 < x < Q, "x out of range")
    need(x * x * (1 + D * yy) % Q == (yy - 1) % Q, "x^2 != u")
    need((x > HALF) == (greatest == 1), "wrong root")
    pts = [(x, y), (h["x2"], h["y2"]), (h["x4"], h["y4"]), (h["x8"], h["y8"])]
    for (X, Y), (X2, Y2) in zip(pts, pts[1:]):
        need(0 <= X2 < Q and 0 <= Y2 < Q, "doubling output out of range")
        XX, YY = X * X % Q, Y * Y % Q
        need(X2 * (A * XX + YY) % Q == 2 * X * Y % Q, "doubling x")
        need(Y2 * (2 - A * XX - YY) % Q == (YY - A * XX) % Q, "doubling y")
    need((h["x8"], h["y8"]) != IDENTITY, "identity")
    return h["x8"], h["y8"]


# ------------------------------------------------------------------------------------ SPEC §5.1
def be2(n: int) -> bytes:
    if not 0 <= n < 65536:
        raise ValueError("survey_index must be in [0, 65536)")
    return n.to_bytes(2, "big")


def ctx_bytes(survey_tx_id: bytes, survey_index: int) -> bytes:
    assert len(survey_tx_id) == 32
    return T_CTX + survey_tx_id + be2(survey_index)


def statement(survey_tx_id: bytes, survey_index: int, kh: bytes) -> int:
    """int_le(B256(T_STMT || survey_tx_id || BE2(survey_index) || kh)[0..31]) (248 bits)."""
    assert len(survey_tx_id) == 32 and len(kh) == 28
    return int.from_bytes(b256(T_STMT + survey_tx_id + be2(survey_index) + kh)[:31], "little")


def registry_asset_name(seed_tx_id: bytes, seed_index: int) -> bytes:
    """SPEC §6.1: B256(T_ASSET || seed.transaction_id || BE2(seed.output_index))."""
    assert len(seed_tx_id) == 32
    return b256(T_ASSET + seed_tx_id + be2(seed_index))


def ipk_input(ipk_x: int) -> bytes:
    """SPEC §2.3: the input of H(ipk) = hash_to_curve_b256(T_IPK || LE32(ipk.x)), ipk.x in [0, Q)."""
    if not 0 <= ipk_x < Q:
        raise ValueError("ipk_x must be a canonical field element")
    return T_IPK + ipk_x.to_bytes(32, "little")


def neg(p):
    """-(x, y) = (-x, y) on a twisted Edwards curve."""
    return ((Q - p[0]) % Q, p[1])


def is_small_order(p) -> bool:
    """`p` (a curve point) lies in the 8-torsion: [8]p = O. On a*x^2 + y^2 = 1 + d*x^2*y^2 with
    a = -1 these are exactly the points with x = 0 (the identity and (0, -1)), y = 0 (order 4) or
    x^2 + y^2 = 0 (order 8: [2]p then has y = 0); `self_test` checks this. SPEC v1.2 §6.1: the
    registry's Register refuses such an ipk (`registry.not_small_order` is the negation)."""
    assert on_curve(p)
    x, y = p
    return x == 0 or y == 0 or (x * x + y * y) % Q == 0


def point_order(p) -> int:
    """The order of a curve point; it divides 8 * ELL (Jubjub has 8 * ELL points, ELL prime)."""
    assert on_curve(p)
    for k in (1, 2, 4, 8):
        if mul(k, p) == IDENTITY:
            return k
    for k in (1, 2, 4, 8):
        if mul(k * ELL, p) == IDENTITY:
            return k * ELL
    raise AssertionError("not a point of Jubjub")


def small_order_points():
    """The 8-torsion of Jubjub as [(name, point, order)]: the identity, (0, -1) of order 2, the
    points (+-i, 0) of order 4 (i = sqrt(-1) <= (q-1)/2), and the four points (+-x8, +-i*x8) of
    order 8 (x8 <= (q-1)/2). An order-8 point doubles to y = 0, i.e. y^2 = -x^2, which with the
    curve equation gives d*x^4 - 2*x^2 - 1 = 0, so x^2 = (1 +- sqrt(1 + d)) / d; exactly one of
    the two roots is a square. Each point is checked to be on the curve and of the stated order."""
    i = sqrt(Q - 1)
    i = min(i, Q - i)
    s = sqrt(1 + D)
    assert s is not None, "1 + d is a square"
    roots = [v for v in ((1 + s) * inv(D) % Q, (1 - s) * inv(D) % Q) if is_square(v)]
    assert len(roots) == 1, "exactly one root x^2 of d*t^2 - 2*t - 1 is a square"
    x8 = sqrt(roots[0])
    x8 = min(x8, Q - x8)
    ix8 = i * x8 % Q
    pts = [("identity", (0, 1), 1), ("order2", (0, Q - 1), 2),
           ("order4_i", (i, 0), 4), ("order4_minus_i", (Q - i, 0), 4),
           ("order8_pp", (x8, ix8), 8), ("order8_pm", (x8, Q - ix8), 8),
           ("order8_mp", (Q - x8, ix8), 8), ("order8_mm", (Q - x8, Q - ix8), 8)]
    for name, p, k in pts:
        assert on_curve(p) and point_order(p) == k and mul(8, p) == IDENTITY, name
    assert len({p for _, p, _ in pts}) == 8
    return pts


# ------------------------------------------------------------------------------------ self test
# arkworks outputs of zkbk `ddh::hash_to_curve` (BLAKE2b-512) and of the DDH PRF, as printed by the
# arkworks probe (docs/research-probe/zkbk-probe/out/encodings.json, keys `hash_to_curve`, `prf_*`).
ARKWORKS_H2C = [
    (b"", 1,
     32197609708354960160624060189661044888540667724155847044624033896080558001652,
     41186218614644002035554469259893963496839896265319151952106318600526755616895),
    (b"example.org/forum", 0,
     1123066255366819168542005683627981182571666155217238822565486106016619971021,
     45916516994279061488346740679988983454400773101037530154716585012495797697110),
    (bytes.fromhex("a630cd42ca73be50cb711955500ce105a4b136ae5cdae7e7af9afaf8cf14fe14"), 3,
     23499617448955756798565117619544498850546883882415277123392714610898309421724,
     8202499903623364606226626281418877639588393154509275207155289417689871988257),
]
ARKWORKS_PRF_KEY = 5962669433541119861667403580266811010538507883772634808474060217695443079356
ARKWORKS_PRF_CTX = 1859913340733559140638119721107466814946406456268825340955171397677076592345
ARKWORKS_PRF_IPK = 30372726718772876980712796983213708026594513528542667364672804610233447244997
# pop-core (Rust, crates/pop-core gen-vectors at SPEC v1.1): its sample issuer's ipk.x, H(ipk) =
# hash_to_curve_b256(T_IPK || LE32(ipk.x)) and the counter of that hash (artifacts/vectors,
# `issuer_ipk_x`, `issuer_prf_base_*`, `registry_register_prf_hint_counter`).
POPCORE_IPK_X = 46686191509638730260055746137135803615100253854167291031788541284382585272864
POPCORE_H_IPK = (18658043463491987680412867072795855697357051856683162803319090326249219004683,
                 16018015558638504525881815044451764273538491789879594248893136185069267242748)
POPCORE_H_IPK_COUNTER = 2
JUBJUB_GEN = (8076246640662884909881801758704306714034609987455869804520522091855516602923,
              13262374693698910701929044844600465831413122818447359594527400194675274060458)


def self_test(verbose: bool = True) -> bool:
    results = []

    def check(name, cond):
        results.append(bool(cond))
        if verbose:
            print(("PASS " if cond else "FAIL ") + name)

    check("q is the BLS12-381 scalar field order",
          Q == 52435875175126190479447740508185965837690552500527637822603658699938581184513)
    check("d = -10240/10241 mod q", D == (-10240 * inv(10241)) % Q)
    check("d is a non-square, -1 is a square (complete addition law)",
          not is_square(D) and is_square(Q - 1))
    check("g = 7 is a non-residue: 7^((q-1)/2) = -1", pow(G, HALF, Q) == Q - 1)
    check("1 + d*y^2 never vanishes: -1/d is a non-square", not is_square(-inv(D)))
    check("Jubjub generator on curve, order ell", on_curve(JUBJUB_GEN) and mul(ELL, JUBJUB_GEN) == IDENTITY)
    check("tag lengths 36/24/17/23/20",
          [len(T_H2C), len(T_CTX), len(T_IPK), len(T_STMT), len(T_ASSET)] == [36, 24, 17, 23, 20])

    # doubling formula vs the addition law on subgroup points
    p = JUBJUB_GEN
    ok = True
    for k in range(1, 40):
        q_ = mul(k * 7919 + 1, p)
        ok &= double_formula(*q_) == add(q_, q_)
    check("doubling formula == addition law (39 points)", ok)

    # arkworks cross-check of everything but the digest (BLAKE2b-512 variant)
    bases = {}
    for inp, ctr, ex, ey in ARKWORKS_H2C:
        pt, c = hash_to_curve(inp, digest_zkbk)
        bases[inp] = pt
        check(f"zkbk-variant hash_to_curve({inp[:8].hex() or 'empty'}..) == arkworks (counter {ctr})",
              pt == (ex, ey) and c == ctr)
        h = make_hint(inp, digest_zkbk)
        check(f"  hint for it verifies, counter {h['counter']}, {len(h['skips'])} skips",
              verify_hint(inp, h, digest_zkbk, max_counter=10**9) == (ex, ey) and h["counter"] == ctr)
    check("PRF x([K]H(ctx)) == arkworks", mul(ARKWORKS_PRF_KEY, bases[b"example.org/forum"])[0] == ARKWORKS_PRF_CTX)
    check("PRF x([K]H(ipk)) == arkworks", mul(ARKWORKS_PRF_KEY, bases[ARKWORKS_H2C[2][0]])[0] == ARKWORKS_PRF_IPK)

    # SPEC v1.1 H(ipk): known answer from pop-core's Rust implementation
    inp = ipk_input(POPCORE_IPK_X)
    pt, c = hash_to_curve(inp)
    check(f"H(ipk) = hash_to_curve_b256(T_IPK || LE32(ipk.x)) == pop-core (counter {POPCORE_H_IPK_COUNTER})",
          len(inp) == 49 and pt == POPCORE_H_IPK and c == POPCORE_H_IPK_COUNTER)
    check("  its hint verifies", verify_hint(inp, make_hint(inp)) == POPCORE_H_IPK)

    # The 8-torsion (cofactor 8) and the small-order test of SPEC v1.2 §6.1.
    named = small_order_points()
    t8 = named[4][1]
    torsion = {mul(k, t8) for k in range(8)}
    check("8-torsion: an order-8 point generates 8 distinct points, exactly small_order_points()",
          len(torsion) == 8 and torsion == {p for _, p, _ in named}
          and sorted(k for _, _, k in named) == [1, 2, 4, 4, 8, 8, 8, 8])
    # Every curve point with x = 0, y = 0 or x^2 + y^2 = 0, solved from the curve equation
    # -x^2 + y^2 = 1 + d*x^2*y^2: x = 0 gives y^2 = 1; y = 0 gives x^2 = -1; y^2 = -x^2 gives
    # d*t^2 - 2*t - 1 = 0 for t = x^2, and then y = +-sqrt(-1)*x.
    sols = {(0, 1), (0, Q - 1)}
    sols |= {(r, 0) for r in (sqrt(Q - 1), Q - sqrt(Q - 1))}
    s1d = sqrt(1 + D)
    for t in ((1 + s1d) * inv(D) % Q, (1 - s1d) * inv(D) % Q):
        if is_square(t):
            r, i_ = sqrt(t), sqrt(Q - 1)
            sols |= {(x, y) for x in (r, Q - r) for y in (i_ * x % Q, (Q - i_) * x % Q)}
    check("the curve points with x = 0, y = 0 or x^2 + y^2 = 0 are exactly the 8-torsion",
          all(on_curve(p) for p in sols) and sols == torsion)
    sample = [mul(k * 7919 + 1, JUBJUB_GEN) for k in range(1, 40)]
    mixed = [add(p, t) for p in sample[:5] for t in torsion if t != IDENTITY]
    check("is_small_order holds on the 8-torsion, on no point of a subgroup sample (39 points) and on "
          "no mixed-order point P + T (5 x 7 points, P in the sample, T != O in the 8-torsion)",
          all(is_small_order(p) for p in torsion) and not any(is_small_order(p) for p in sample)
          and not any(is_small_order(p) for p in mixed)
          and all(point_order(p) % ELL == 0 and point_order(p) > ELL for p in mixed))
    p0 = sample[0]
    check("the twin (x, -y) of a subgroup point P is -P + (0, -1), of order 2*ELL, not of small order",
          (p0[0], (Q - p0[1]) % Q) == add(neg(p0), (0, Q - 1)) and point_order((p0[0], (Q - p0[1]) % Q)) == 2 * ELL
          and not is_small_order((p0[0], (Q - p0[1]) % Q)))

    # b256 variant: hint generation agrees with the plain loop; negative hints are rejected
    for i in range(40):
        inp = ctx_bytes(bytes([i]) * 32, i)
        pt, c = hash_to_curve(inp)
        h = make_hint(inp)
        if verify_hint(inp, h) != pt or h["counter"] != c:
            check(f"b256 hint == loop for input {i}", False)
            break
    else:
        check("b256: make_hint agrees with hash_to_curve and verifies (40 inputs)", True)
    return all(results)


# ------------------------------------------------------------------------------------ CLI
def _hint_json(inp: bytes) -> dict:
    h = make_hint(inp)
    return {"input_hex": inp.hex(), **h}


def main(argv):
    if len(argv) < 2 or argv[1] == "selftest":
        ok = self_test()
        print("ALL PASS" if ok else "SOME CHECKS FAILED")
        return 0 if ok else 1
    cmd = argv[1]
    if cmd == "hint":
        print(json.dumps(_hint_json(bytes.fromhex(argv[2])), indent=1))
    elif cmd == "ctx":
        cb = ctx_bytes(bytes.fromhex(argv[2]), int(argv[3]))
        print(json.dumps({"ctx_bytes": cb.hex(), **_hint_json(cb)}, indent=1))
    elif cmd == "statement":
        print(statement(bytes.fromhex(argv[2]), int(argv[3]), bytes.fromhex(argv[4])))
    elif cmd == "ipk":
        inp = ipk_input(int(argv[2], 0))
        print(json.dumps(_hint_json(inp), indent=1))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
