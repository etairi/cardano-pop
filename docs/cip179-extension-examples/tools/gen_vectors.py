#!/usr/bin/env python3
"""Generate (or check) the JSON test vectors of the CIP-179 proof-of-personhood (PoP) amendment.

Usage (from any directory):
    python3 gen_vectors.py                        # (re)write the four vectors in the parent directory
    python3 gen_vectors.py --check                # recompute them and compare with the files on disk
    python3 gen_vectors.py --import-pop-core DIR  # refresh pop-core-sample.json from pop-core's
                                                  #   artifacts/vectors directory DIR, then write

The cryptographic core of the vectors is a real attestation made by the reference prover
(pop-core, `cargo run --release -p pop-core --bin gen-vectors`), kept as a snapshot in
pop-core-sample.json: the issuer key, its registry entry (seed, Register hint, datum with the
issuer's authorization), the survey reference, the voting key, `today`, the H(ctx) hint, the
nullifier, the verifying key and the Groth16 proof. This generator re-derives every value of the
snapshot that does not need the prover, with its own standard-library implementation of
CIP-0179-updated.md ("Personhood eligibility") and docs/SPEC.md (v1.2), and stops at the first
difference:
  * ipk = [isk]·G on the curve and not of small order; the registry datum's
    H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x)) and the Register redeemer's hint for it,
    which must pass the on-chain hint checks (SPEC §2.2, §2.3, §6.1);
  * the registry NFT asset name from the registration seed (SPEC §6.1), and the issuer's
    authorization in the datum's info: a zkbk Schnorr signature by ipk on T_AUTH ‖ asset ‖ admin
    (SPEC §3.1);
  * ctx_bytes, H(ctx) = hash_to_curve_b256(ctx_bytes) and its hint, which must also pass the
    on-chain hint checks (SPEC §2.2); the statement; the nullifier x([K]·H(ctx)) from the
    holder's PRF key (SPEC §5.1);
  * circuit_id of the verifying key (SPEC §2.3) and the public-input vector (SPEC §5.2);
  * the Plutus-data CBOR of the attestation, the redeemer, the issuer datum, the Register
    redeemer and the verifying key, byte for byte against pop-core's encoder (SPEC §6).
The Groth16 equation needs a pairing, which the standard library lacks; tools/check_proof.py
checks it with the Plutus BLS12-381 builtins (Aiken).

The verifier script hash and the registry policy id are those of the reference scripts of SPEC
v1.2 (onchain/plutus.json, Aiken v1.1.24), kept here as constants: the registry policy id is the
hash of issuer_registry, and the verifier the hash of the pop_attest template applied to
(registry policy id, verifying key) as in CIP "Accepted deployments" item 3. They were computed
offline with `aiken blueprint apply` (onchain/scripts/apply_params.sh) and with pop's own UPLC
parameter application (`pop onchain build`), which agree byte for byte, and cardano-cli's script
hash agrees. They change whenever the scripts change; validate_vectors.py compares the registry
and template hashes with the repository's blueprint when it is present. The scripts are not
audited.

Self-tests run first and abort on failure:
  * Jubjub constants and the order of the generator;
  * the registry's small-order predicate (SPEC v1.2 §6.1) is false exactly on the 8 points of
    small order: checked on the 8-torsion and on points P + T of mixed order;
  * zkbk's ddh::hash_to_curve (BLAKE2b-512) and the DDH PRF reproduce three arkworks outputs
    recorded by an earlier probe of zkbk fp-snark (bls12-381-credentials @ 6b52cb5); this anchors
    the curve arithmetic that hash_to_curve_b256 shares;
  * a zkbk Schnorr signature made by pop-core verifies, and altered ones (message, challenge,
    the non-canonical s + ℓ) do not;
  * tampered hints fail the hint checks, for H(ctx) and for H(ipk); in particular the other root,
    which yields −H and so the nullifier q − n, passes every check except the root check.

Python >= 3.8, standard library only.
"""

import argparse
import hashlib
import json
import pathlib
import sys

# --------------------------------------------------------------------------------------------
# Curve constants (CIP "What an attestation proves"; SPEC preamble; arkworks 0.5)
# --------------------------------------------------------------------------------------------
Q = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001  # BLS12-381 Fr = Jubjub Fq
L = 0x0E7DB4EA6533AFA906673B0101343B00A6682093CCC81082D0970E5ED6F72CB7  # Jubjub prime subgroup
A = Q - 1  # a = -1
D = 0x2A9318E74BFA2B48F5FD9207E6BD7FD4292D7F6D37579D2601065FD6D6343EB1  # -10240/10241
G_NR = 7  # quadratic non-residue used by the skip proofs
GEN = (
    8076246640662884909881801758704306714034609987455869804520522091855516602923,
    13262374693698910701929044844600465831413122818447359594527400194675274060458,
)
IDENTITY = (0, 1)
DAY_MS = 86_400_000
MAX_COUNTER = 32  # the on-chain verifier rejects counter > 32
HINT_FIELDS = ("counter", "skips", "x", "x2", "y2", "x4", "y4", "x8", "y8")

# Domain tags (SPEC §2.1)
T_H2C = b"CIP179-POP/ddh/hash-to-curve-b256/v1"
T_CTX = b"CIP179-POP/ctx/survey/v1"
T_IPK = b"CIP179-POP/ipk/v1"
T_STMT = b"CIP179-POP/statement/v1"
T_ASSET = b"CIP179-POP/issuer/v1"
T_AUTH = b"CIP179-POP/registry-auth/v1"
ZKBK_H2C_DOMAIN = b"fp-snark/prf/ddh/hash-to-curve/v1"  # zkbk prf/ddh/mod.rs (self-tests only)

# Mainnet slot schedule after the Shelley hard fork (slot 4,492,800 at 2020-07-29T21:44:51Z,
# 1 s slots, 432,000-slot epochs starting at epoch 208). Used only to give the illustrative
# transaction a self-consistent slot and epoch.
SHELLEY_ZERO_TIME_S, SHELLEY_ZERO_SLOT, SHELLEY_ZERO_EPOCH, EPOCH_SLOTS = 1596059091, 4492800, 208, 432000

# --------------------------------------------------------------------------------------------
# Illustrative inputs (fillers in the style of the CIP-179 examples; never real keys)
# --------------------------------------------------------------------------------------------
OWNER_KEYHASH = bytes([0xCD]) * 28
REGISTRY_UTXO = (bytes([0x8E]) * 32, 0)  # the UTxO holding the NFT and the IssuerDatum
END_EPOCH = 665
VALIDITY_START_MS = 12 * 3_600_000  # validity interval [12:00, 13:00) UTC of day `today`
VALIDITY_LENGTH_MS = 3_600_000  # upper bound exclusive (Conway invalid_hereafter)
INCLUSION_DELAY_S = 61  # the transaction is included 61 s after the interval opens
DEFINITION_LEAD_S = 2 * 86_400  # the survey definition was included two days before
COPYCAT_SEED = (bytes([0xC0]) * 32, 1)  # variant: an entry registered by somebody else for the same key
COPYCAT_ADMIN = bytes([0xA7]) * 28
SMALL_ORDER_SEED = (bytes([0x50]) * 32, 2)  # variant: a Register whose issuer key is of small order
SMALL_ORDER_ADMIN = bytes([0xAD]) * 28
SMALL_ORDER_NONCE = 4242  # the s of the authorization forged under the identity (no secret needed)

# --------------------------------------------------------------------------------------------
# The reference deployment of SPEC v1.2 (see the module docstring; the scripts are not audited)
# --------------------------------------------------------------------------------------------
REGISTRY_POLICY = bytes.fromhex("f5106ba82c81276365c9cb0cf3b51340257f3e8c3a83582b4346a911")  # issuer_registry
VERIFIER_TEMPLATE_HASH = bytes.fromhex("5fa529d311aad9c950a04560af26994ad89a910ff2c25e7a9f83e930")  # pop_attest
VERIFIER_SCRIPT_HASH = bytes.fromhex("af3a15819488c84aabb4ba4f196c816d5a4e93d5ef14da539a795edb")  # applied
# The circuit_id of the verifying key that VERIFIER_SCRIPT_HASH embeds (artifacts/keys/attest.vk):
# a snapshot with another key would need another verifier hash, so the generator refuses it.
VERIFIER_CIRCUIT_ID = bytes.fromhex("36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c")
SCRIPTS_SOURCE = (
    "the reference scripts of SPEC v1.2 (onchain/plutus.json of the reference implementation, Aiken "
    "v1.1.24; not audited): registryPolicy is the hash of issuer_registry, verifierTemplateHash the hash "
    "of pop_attest before parameter application, and verifier the hash of pop_attest applied to "
    "(registryPolicy, verifyingKey) as in CIP 'Accepted deployments' item 3, computed offline with "
    "aiken blueprint apply (onchain/scripts/apply_params.sh) and with pop onchain build (pop's own UPLC "
    "parameter application), which agree byte for byte; cardano-cli 11.0 hashes the applied script alike"
)

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
EXAMPLES_DIR = TOOLS_DIR.parent
SNAPSHOT = TOOLS_DIR / "pop-core-sample.json"


# --------------------------------------------------------------------------------------------
# Field and Jubjub arithmetic
# --------------------------------------------------------------------------------------------
def b256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


def int_le(b: bytes) -> int:
    return int.from_bytes(b, "little")


def be2(n: int) -> bytes:
    return n.to_bytes(2, "big")


def is_square(n: int) -> bool:
    n %= Q
    return n == 0 or pow(n, (Q - 1) // 2, Q) == 1


def sqrt_mod(n: int):
    """Tonelli-Shanks; returns the smaller of the two roots, or None for a non-residue."""
    n %= Q
    if n == 0:
        return 0
    if not is_square(n):
        return None
    s, t = 0, Q - 1
    while t % 2 == 0:
        s, t = s + 1, t // 2
    z = 2
    while is_square(z):
        z += 1
    m, c, tt, r = s, pow(z, t, Q), pow(n, t, Q), pow(n, (t + 1) // 2, Q)
    while tt != 1:
        i, t2 = 0, tt
        while t2 != 1:
            t2, i = t2 * t2 % Q, i + 1
        b = pow(c, 1 << (m - i - 1), Q)
        m, c, tt, r = i, b * b % Q, tt * b * b % Q, r * b % Q
    assert r * r % Q == n
    return min(r, Q - r)


def on_curve(p) -> bool:
    x, y = p
    return (A * x * x + y * y - 1 - D * x * x * y * y) % Q == 0


def ed_add(p, r):
    (x1, y1), (x2, y2) = p, r
    t = D * x1 * x2 * y1 * y2 % Q
    return (
        (x1 * y2 + y1 * x2) * pow(1 + t, -1, Q) % Q,
        (y1 * y2 - A * x1 * x2) * pow(1 - t, -1, Q) % Q,
    )


def ed_mul(k: int, p):
    acc = IDENTITY
    while k:
        if k & 1:
            acc = ed_add(acc, p)
        p = ed_add(p, p)
        k >>= 1
    return acc


def point_from_y(y: int, greatest: bool):
    """arkworks get_point_from_y_unchecked: x^2 = (y^2 - 1) / (1 + d*y^2); `greatest` picks the
    larger of x and -x as integers in [0, q). Returns None when x^2 is a non-residue."""
    u = (y * y - 1) * pow(1 + D * y * y, -1, Q) % Q
    x = sqrt_mod(u)
    if x is None:
        return None
    lo, hi = sorted([x, (-x) % Q])
    return (hi if greatest else lo, y)


def hash_to_curve_zkbk(inp: bytes):
    """zkbk ddh::hash_to_curve (BLAKE2b-512). The protocol no longer uses it (since SPEC v1.1,
    H(ipk) is hashed with hash_to_curve_b256 too); the self-tests use it to anchor point_from_y and the
    curve arithmetic to outputs recorded from arkworks."""
    counter = 0
    while True:
        d = hashlib.blake2b(
            ZKBK_H2C_DOMAIN + len(inp).to_bytes(8, "little") + inp + counter.to_bytes(4, "little"),
            digest_size=64,
        ).digest()
        p = point_from_y(int_le(d[:63]) % Q, d[63] & 1 == 1)
        if p is not None:
            p8 = ed_mul(8, p)
            if p8 != IDENTITY:
                return p8
        counter += 1


def h2c_b256_try(inp: bytes, counter: int):
    """One try of hash_to_curve_b256 (SPEC §2.2): returns (y, greatest)."""
    pre = len(inp).to_bytes(8, "little") + inp + counter.to_bytes(4, "little")
    dig = b256(T_H2C + b"\x00" + pre) + b256(T_H2C + b"\x01" + pre)
    return int_le(dig[:63]) % Q, dig[63] & 1 == 1


def hash_to_curve_b256(inp: bytes):
    """SPEC §2.2. Returns (H, hint) where hint is the H2CHint the on-chain verifier checks."""
    skips = []
    for counter in range(MAX_COUNTER + 1):
        y, greatest = h2c_b256_try(inp, counter)
        p = point_from_y(y, greatest)
        if p is not None:
            p2 = ed_add(p, p)
            p4 = ed_add(p2, p2)
            p8 = ed_add(p4, p4)
            if p8 != IDENTITY:
                hint = {
                    "counter": counter, "skips": skips, "x": p[0],
                    "x2": p2[0], "y2": p2[1], "x4": p4[0], "y4": p4[1], "x8": p8[0], "y8": p8[1],
                }
                return p8, hint
        # Skip proof: 0 if y^2 = 1, else s with s^2 * (1 + d*y^2) = g * (y^2 - 1).
        if y * y % Q == 1:
            skips.append(0)
        else:
            u = (y * y - 1) * pow(1 + D * y * y, -1, Q) % Q
            s = sqrt_mod(G_NR * u)
            if s is None:  # u is a square whose point clears to the identity: probability ~3/q
                raise ValueError("counter %d cannot be proven skipped with SPEC §2.2 hints" % counter)
            skips.append(s)
    raise ValueError("no point within %d tries (SPEC §2.2 liveness limit)" % MAX_COUNTER)


def verify_hint(inp: bytes, hint: dict, root_check: bool = True):
    """Independent re-implementation of the on-chain hint checks (CIP "Hint verification",
    SPEC §2.2). Returns H or None. `root_check=False` drops the root check; it exists only to
    show, in the self-tests, that the other root passes every other check."""
    c, skips = hint["counter"], hint["skips"]
    if not (0 <= c <= MAX_COUNTER) or len(skips) != c:
        return None
    for i in range(c):
        y, _ = h2c_b256_try(inp, i)
        y2 = y * y % Q
        if y2 != 1 and (skips[i] * skips[i] * (1 + D * y2) - G_NR * (y2 - 1)) % Q != 0:
            return None
    y, greatest = h2c_b256_try(inp, c)
    x = hint["x"]
    if not (0 < x < Q) or (x * x * (1 + D * y * y) - (y * y - 1)) % Q != 0:
        return None
    if root_check and (x > (Q - 1) // 2) != greatest:
        return None
    cur = (x, y)
    for nx, ny in ((hint["x2"], hint["y2"]), (hint["x4"], hint["y4"]), (hint["x8"], hint["y8"])):
        X, Y = cur
        if not (0 <= nx < Q and 0 <= ny < Q):
            return None
        if (nx * (A * X * X + Y * Y) - 2 * X * Y) % Q != 0:
            return None
        if (ny * (2 - A * X * X - Y * Y) - (Y * Y - A * X * X)) % Q != 0:
            return None
        cur = (nx, ny)
    if cur == IDENTITY:
        return None
    return cur


# --------------------------------------------------------------------------------------------
# Protocol values (SPEC §2.3, §5.1, §6.1)
# --------------------------------------------------------------------------------------------
def ctx_bytes(tx_id: bytes, index: int) -> bytes:
    return T_CTX + tx_id + be2(index)


def statement(tx_id: bytes, index: int, kh: bytes) -> int:
    return int_le(b256(T_STMT + tx_id + be2(index) + kh)[:31])


def registry_asset_name(seed_tx: bytes, seed_index: int) -> bytes:
    return b256(T_ASSET + seed_tx + be2(seed_index))


def encode_public_key(pk) -> bytes:
    return pk[0].to_bytes(32, "little")  # first 32 bytes of zkbk utils::serialize(pk) = x LE32


def ipk_bytes(ipk) -> bytes:
    """The hash-to-curve input of H(ipk) (SPEC §2.3): T_IPK ‖ LE32(ipk.x)."""
    return T_IPK + encode_public_key(ipk)


def serialize_point(p) -> bytes:
    """zkbk utils::serialize of a Jubjub affine point (arkworks, uncompressed): LE32(x) ‖ LE32(y)."""
    return p[0].to_bytes(32, "little") + p[1].to_bytes(32, "little")


def auth_message(asset_name: bytes, admin: bytes) -> bytes:
    """What an issuer signs to authorize a registry entry (SPEC §3.1): T_AUTH ‖ asset_name ‖ admin."""
    return T_AUTH + asset_name + admin


def schnorr_challenge(pk, r, msg: bytes) -> bytes:
    """zkbk Schnorr challenge e = BLAKE2s-256(ser(pk) ‖ ser(R) ‖ msg) (no salt)."""
    return hashlib.blake2s(serialize_point(pk) + serialize_point(r) + msg, digest_size=32).digest()


def schnorr_verify(pk, msg: bytes, sig: bytes) -> bool:
    """zkbk Schnorr verification over Jubjub (fp-snark signature/schnorr; generator GEN, no salt).
    sig = LE32(s) ‖ e (64 bytes, zkbk CanonicalSerialize, which rejects s >= ℓ); valid iff
    e = BLAKE2s-256(ser(pk) ‖ ser(R) ‖ msg) with R = [s]·G + [int_le(e) mod ℓ]·pk."""
    if len(sig) != 64 or int_le(sig[:32]) >= L:
        return False
    s, e = int_le(sig[:32]), sig[32:]
    r = ed_add(ed_mul(s, GEN), ed_mul(int_le(e) % L, pk))
    return schnorr_challenge(pk, r, msg) == e


def schnorr_sign(sk: int, msg: bytes, k: int) -> bytes:
    """zkbk Schnorr signing with the nonce k given (self-tests only: a signer draws k at random)."""
    e = schnorr_challenge(ed_mul(sk, GEN), ed_mul(k, GEN), msg)
    return ((k - int_le(e) * sk) % L).to_bytes(32, "little") + e


def in_prime_subgroup(p) -> bool:
    """p is a point of the prime-order subgroup other than the identity."""
    return on_curve(p) and p != IDENTITY and ed_mul(L, p) == IDENTITY


def not_small_order(p) -> bool:
    """The registry's Register check on ipk (SPEC v1.2 §6.1), on integers in [0, q): x ≠ 0, y ≠ 0
    and x² + y² ≢ 0 (mod q). For a point of the curve it holds exactly when [8]·p is not the
    identity (x = 0: orders 1 and 2; y = 0: order 4; x² + y² = 0: order 8)."""
    x, y = p
    return x != 0 and y != 0 and (x * x + y * y) % Q != 0


def small_order_points():
    """The 8 points whose order divides 8, as [ℓ]·P for the curve points P = point_from_y(y) with
    y = 2, 3, …: ℓ is odd, so [ℓ]·P runs through the 8-torsion as P's torsion part does."""
    points, y = set(), 2
    while len(points) < 8:
        p = point_from_y(y, False)
        if p is not None:
            points.add(ed_mul(L, p))
        y += 1
    return points


def small_order(p) -> int:
    """The order of a point of the 8-torsion."""
    return next(k for k in (1, 2, 4, 8) if ed_mul(k, p) == IDENTITY)


def authorization_ok(ipk, asset_name: bytes, admin: bytes, info: bytes) -> bool:
    """Whether a registry entry's info is its issuer's authorization (CIP "Issuer registry", SPEC
    §3.1, pop-core registry::verify_issuer_authorization): ipk is a non-identity point of the
    prime-order subgroup (under a key of small order, signatures can be forged) and info is a
    zkbk Schnorr signature by ipk on T_AUTH ‖ asset_name ‖ admin."""
    return in_prime_subgroup(ipk) and schnorr_verify(ipk, auth_message(asset_name, admin), info)


def circuit_id(vk: dict) -> bytes:
    """blake2b_256(alpha ‖ beta ‖ gamma ‖ delta ‖ BE2(n) ‖ ic_0 ‖ … ‖ ic_n), compressed points."""
    head = b"".join(bytes.fromhex(vk[k]) for k in ("alpha", "beta", "gamma", "delta"))
    return b256(head + be2(len(vk["ic"]) - 1) + b"".join(bytes.fromhex(p) for p in vk["ic"]))


def mainnet_slot(posix_s: int) -> int:
    return SHELLEY_ZERO_SLOT + (posix_s - SHELLEY_ZERO_TIME_S)


def mainnet_epoch(slot: int) -> int:
    return SHELLEY_ZERO_EPOCH + (slot - SHELLEY_ZERO_SLOT) // EPOCH_SLOTS


# --------------------------------------------------------------------------------------------
# Plutus data: cardano-cli detailed JSON schema and CBOR (as Aiken serialise_data / the node)
# --------------------------------------------------------------------------------------------
class Constr:
    def __init__(self, index, fields):
        self.index, self.fields = index, fields


def pd_json(v):
    if isinstance(v, Constr):
        return {"constructor": v.index, "fields": [pd_json(f) for f in v.fields]}
    if isinstance(v, bool):
        raise TypeError("no booleans in Plutus data")
    if isinstance(v, int):
        return {"int": v}
    if isinstance(v, (bytes, bytearray)):
        return {"bytes": bytes(v).hex()}
    if isinstance(v, list):
        return {"list": [pd_json(e) for e in v]}
    raise TypeError(type(v))


def _cbor_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    for width, code in ((1, 24), (2, 25), (4, 26), (8, 27)):
        if n < 1 << (8 * width):
            return bytes([(major << 5) | code]) + n.to_bytes(width, "big")
    raise ValueError(n)


def _cbor_bytes(b: bytes) -> bytes:
    if len(b) <= 64:
        return _cbor_head(2, len(b)) + b
    chunks = b"".join(_cbor_head(2, len(b[i:i + 64])) + b[i:i + 64] for i in range(0, len(b), 64))
    return b"\x5f" + chunks + b"\xff"  # indefinite-length, <= 64-byte chunks (ledger rule)


def pd_cbor(v) -> bytes:
    if isinstance(v, Constr):
        assert 0 <= v.index < 7
        return _cbor_head(6, 121 + v.index) + pd_cbor(list(v.fields))
    if isinstance(v, bool):
        raise TypeError("no booleans in Plutus data")
    if isinstance(v, int):
        if 0 <= v < 1 << 64:
            return _cbor_head(0, v)
        if -(1 << 64) <= v < 0:
            return _cbor_head(1, -1 - v)
        mag = v if v > 0 else -1 - v
        return (b"\xc2" if v > 0 else b"\xc3") + _cbor_bytes(mag.to_bytes((mag.bit_length() + 7) // 8, "big"))
    if isinstance(v, (bytes, bytearray)):
        return _cbor_bytes(bytes(v))
    if isinstance(v, list):
        return b"\x80" if not v else b"\x9f" + b"".join(pd_cbor(e) for e in v) + b"\xff"
    raise TypeError(type(v))


def h2c_hint_data(hint: dict) -> Constr:
    return Constr(0, [hint["counter"], list(hint["skips"])] + [hint[k] for k in HINT_FIELDS[2:]])


def attestation_data(a: dict) -> Constr:
    """`Attestation` (SPEC §6.2) from the snapshot's attestation fields."""
    return Constr(0, [
        bytes.fromhex(a["surveyTxId"]), a["surveyIndex"], bytes.fromhex(a["issuer"]), bytes.fromhex(a["voter"]),
        a["today"], int(a["nullifier"]), h2c_hint_data(hint_ints(a["h2c"])),
        bytes.fromhex(a["proofA"]), bytes.fromhex(a["proofB"]), bytes.fromhex(a["proofC"]),
    ])


def issuer_datum_data(d: dict) -> Constr:
    return Constr(0, [int(d["ipkX"]), int(d["ipkY"]), int(d["prfBaseX"]), int(d["prfBaseY"]),
                      int(d["revocationRoot"]), bytes.fromhex(d["admin"]), bytes.fromhex(d["info"])])


def registry_mint_data(seed, hint: dict) -> Constr:
    """`RegistryMint` Register (SPEC §6.1): Constr 0 [seed : OutputReference, prf_hint : H2CHint],
    with OutputReference = Constr 0 [transaction_id, output_index]."""
    return Constr(0, [Constr(0, [bytes.fromhex(seed[0]), seed[1]]), h2c_hint_data(hint)])


def verifying_key_data(vk: dict) -> Constr:
    return Constr(0, [bytes.fromhex(vk[k]) for k in ("alpha", "beta", "gamma", "delta")]
                  + [[bytes.fromhex(p) for p in vk["ic"]]])


def hint_ints(h: dict) -> dict:
    out = {k: int(h[k]) for k in HINT_FIELDS if k != "skips"}
    out["skips"] = [int(s) for s in h["skips"]]
    return out


# --------------------------------------------------------------------------------------------
# Self-tests
# --------------------------------------------------------------------------------------------
# Recorded by the zkbk probe (arkworks 0.5, fp-snark bls12-381-credentials @ 6b52cb5):
ARKWORKS_H2C = [
    ("", 32197609708354960160624060189661044888540667724155847044624033896080558001652,
     41186218614644002035554469259893963496839896265319151952106318600526755616895),
    ("6578616d706c652e6f72672f666f72756d",
     1123066255366819168542005683627981182571666155217238822565486106016619971021,
     45916516994279061488346740679988983454400773101037530154716585012495797697110),
    ("a630cd42ca73be50cb711955500ce105a4b136ae5cdae7e7af9afaf8cf14fe14",
     23499617448955756798565117619544498850546883882415277123392714610898309421724,
     8202499903623364606226626281418877639588393154509275207155289417689871988257),
]
ARKWORKS_PRF_KEY = 5962669433541119861667403580266811010538507883772634808474060217695443079356
ARKWORKS_PRF_CTX_OUTPUT = 1859913340733559140638119721107466814946406456268825340955171397677076592345

# A zkbk Schnorr signature made by pop-core (artifacts/vectors/sample/credential.json of the SPEC v1
# run, 2026-10-02): the sample issuer's signature on its credential, schema_id ‖ utils::serialize(root),
# with the issuer key and the Merkle root (Jubjub points) decompressed from that file.
ZKBK_SCHNORR_KAT = {
    "pk": (14328911075896749791743091343005739051341102968010611735642756096592148981002,
           39036105473940409520853985753857519383462367894353577827489152944810148164161),
    "msg_prefix": b"PHCADA01",
    "root": (17064949239987253439648006443112480841897566806649172461231355833190581174330,
             39129316090957125555421305234327708376803364652802721436619977991613657540168),
    "sig": "8d1f9d203c9193dedd68359052d8298a652d64ffd43a1f477e338fb3ed9c6b01"
           "116121b75d1b2f959803f5c224a1f68306e7f338cca7de032a3bb955759536a7",
}


def self_test():
    assert D == (-10240 * pow(10241, -1, Q)) % Q, "d"
    assert not is_square(D) and is_square(Q - 1), "d non-square, -1 square"
    assert not is_square(G_NR), "g = 7 non-residue"
    assert on_curve(GEN) and ed_mul(L, GEN) == IDENTITY, "generator order"
    torsion = small_order_points()
    assert all(on_curve(t) for t in torsion), "8-torsion on the curve"
    assert sorted(small_order(t) for t in torsion) == [1, 2, 4, 4, 8, 8, 8, 8], "8-torsion orders"
    assert not any(not_small_order(t) for t in torsion), "the small-order predicate refuses the 8-torsion"
    for k in (1, 2, 12345):
        p = ed_mul(k, GEN)
        assert all(not_small_order(ed_add(p, t)) for t in torsion), "it accepts P + T, P of order ℓ"
    for inp_hex, x, y in ARKWORKS_H2C:
        assert hash_to_curve_zkbk(bytes.fromhex(inp_hex)) == (x, y), "zkbk hash_to_curve " + inp_hex
    h = hash_to_curve_zkbk(b"example.org/forum")
    assert ed_mul(ARKWORKS_PRF_KEY, h)[0] == ARKWORKS_PRF_CTX_OUTPUT, "DDH PRF"
    kat = ZKBK_SCHNORR_KAT
    msg, sig = kat["msg_prefix"] + serialize_point(kat["root"]), bytes.fromhex(kat["sig"])
    assert schnorr_verify(kat["pk"], msg, sig), "zkbk Schnorr signature recorded from pop-core"
    assert not schnorr_verify(kat["pk"], msg + b"\x00", sig), "Schnorr: another message"
    assert not schnorr_verify(kat["pk"], msg, sig[:63] + bytes([sig[63] ^ 1])), "Schnorr: another e"
    non_canonical = (int_le(sig[:32]) + L).to_bytes(32, "little") + sig[32:]
    assert not schnorr_verify(kat["pk"], msg, non_canonical), "Schnorr: s + ℓ (rejected like arkworks)"
    assert schnorr_verify(ed_mul(12345, GEN), b"abc", schnorr_sign(12345, b"abc", 67890)), "Schnorr round trip"
    # Under the identity key anybody can sign (R = [s]·G), which is why an authorization also
    # requires ipk to be a non-identity point of the prime-order subgroup.
    msg = auth_message(bytes(32), bytes(28))
    forged = (4242).to_bytes(32, "little") + schnorr_challenge(IDENTITY, ed_mul(4242, GEN), msg)
    assert schnorr_verify(IDENTITY, msg, forged), "identity key: a signature without a secret verifies"
    assert not authorization_ok(IDENTITY, bytes(32), bytes(28), forged), "identity key is not an issuer key"


def other_root_hint(hint: dict) -> dict:
    """The hint for −H: every x-coordinate negated, y-coordinates unchanged ([2](−P) = −[2]P)."""
    t = dict(hint)
    for k in ("x", "x2", "x4", "x8"):
        t[k] = (Q - hint[k]) % Q
    return t


def check_hint_rejections(inp: bytes, hint: dict, h):
    assert verify_hint(inp, hint) == h, "honest hint must verify"
    neg = other_root_hint(hint)
    assert verify_hint(inp, neg, root_check=False) == ((Q - h[0]) % Q, h[1]), \
        "the other root must pass every check but the root check (it yields -H)"
    bad = [("other root (-H)", neg)]
    t = dict(hint); t["x"] = Q - hint["x"]; bad.append(("x negated alone", t))
    t = dict(hint); t["x"] = hint["x"] + Q; bad.append(("x + q", t))
    t = dict(hint); t["y8"] = (hint["y8"] + 1) % Q; bad.append(("y8 + 1", t))
    t = dict(hint); t["x8"] = hint["x8"] + Q; bad.append(("x8 + q", t))
    t = dict(hint); t["counter"] = hint["counter"] + 1; bad.append(("counter + 1", t))
    for s in (0, 1, G_NR):  # claim that the successful try failed
        t = dict(hint); t["counter"] = hint["counter"] + 1; t["skips"] = hint["skips"] + [s]
        bad.append(("skip the valid try with witness %d" % s, t))
    if hint["counter"] > 0:
        t = dict(hint); t["skips"] = [s + 1 for s in hint["skips"]]; bad.append(("skips + 1", t))
        t = dict(hint); t["counter"] = hint["counter"] - 1; t["skips"] = hint["skips"][:-1]
        bad.append(("use a failed try", t))
    for name, tampered in bad:
        assert verify_hint(inp, tampered) is None, "tampered hint accepted: " + name


# --------------------------------------------------------------------------------------------
# The pop-core snapshot
# --------------------------------------------------------------------------------------------
def import_pop_core(vectors_dir: pathlib.Path) -> dict:
    """Build the snapshot from pop-core's artifacts/vectors (attestation.json and the sample
    secrets). Field elements become decimal strings; byte strings stay lowercase hex."""
    a = json.loads((vectors_dir / "attestation.json").read_text(encoding="utf-8"))
    holder = json.loads((vectors_dir / "sample" / "holder.secret.json").read_text(encoding="utf-8"))
    issuer = json.loads((vectors_dir / "sample" / "issuer.secret.json").read_text(encoding="utf-8"))
    att, d, reg = a["attestation"], a["issuer"]["datum"], a["registry_register"]
    h = att["h2c"]
    dec = lambda v: str(int(v, 16))  # noqa: E731  pop-core writes hint values as BE hex

    def hint_dec(hint):
        return {"counter": hint["counter"], "skips": [dec(s) for s in hint["skips"]],
                **{k: dec(hint[k]) for k in HINT_FIELDS[2:]}}

    # pop-core repeats the registry entry in two places; they must agree.
    for got, want, what in (
        (reg["asset_name"], a["issuer"]["asset_name"], "asset name"),
        (reg["seed"], a["issuer"]["registry_seed"], "registry seed"),
        (reg["datum_cbor"], a["issuer"]["datum_cbor"], "datum CBOR"),
        (reg["admin"], d["admin"], "admin"), (reg["info"], d["info"], "info"),
        (reg["h2c_input"], ipk_bytes((int(d["ipk_x"]), int(d["ipk_y"]))).hex(), "H(ipk) input"),
    ):
        _eq(got, want, "pop-core registry_register vs issuer: " + what)
    return {
        "description": (
            "Snapshot of a real attestation and of its issuer's registry entry (Register hint, "
            "authorization), made by the reference prover; the input of gen_vectors.py. Field "
            "elements are decimal strings in [0, q); byte strings are lowercase hex. The test "
            "secrets are pop-core's sample issuer and holder keys (test values only)."
        ),
        "source": {
            "generator": a["generator"],
            "generatedAtUnixS": a["generated_at_unix_s"],
            "files": ["artifacts/vectors/attestation.json", "artifacts/vectors/sample/holder.secret.json",
                      "artifacts/vectors/sample/issuer.secret.json"],
            "spec": a["spec"],
        },
        "attestation": {
            "surveyTxId": att["survey_tx_id"], "surveyIndex": att["survey_index"],
            "issuer": att["issuer"], "voter": att["voter"], "today": att["today"],
            "nullifier": dec(att["nullifier"]),
            "h2c": hint_dec(h),
            "proofA": att["proof_a"], "proofB": att["proof_b"], "proofC": att["proof_c"],
        },
        "issuer": {
            "assetName": a["issuer"]["asset_name"],
            "registrySeed": [a["issuer"]["registry_seed"]["transaction_id"],
                             a["issuer"]["registry_seed"]["output_index"]],
            "prfHint": hint_dec(reg["prf_hint"]),
            "datum": {"ipkX": d["ipk_x"], "ipkY": d["ipk_y"], "prfBaseX": d["prf_base_x"],
                      "prfBaseY": d["prf_base_y"], "revocationRoot": d["revocation_root"],
                      "admin": d["admin"], "info": d["info"]},
        },
        "verifyingKey": {k: a["vk"][k] for k in ("alpha", "beta", "gamma", "delta", "ic")},
        "circuitId": a["vk"]["circuit_id"],
        "statement": a["statement"],
        "publicInputs": a["public_inputs"],
        "cbor": {"attestation": a["attestation_cbor"], "redeemer": a["redeemer_cbor"],
                 "issuerDatum": a["issuer"]["datum_cbor"], "registryMint": reg["mint_redeemer_cbor"],
                 "verifyingKey": a["vk"]["plutus_data_cbor"]},
        "testSecrets": {"issuerSecretKey": str(int(issuer["sk"], 16)),
                        "holderPrfKey": str(int(holder["prf_key"], 16))},
    }


def _eq(got, want, what):
    if got != want:
        raise AssertionError("pop-core snapshot: %s differs\n  derived:  %r\n  snapshot: %r" % (what, got, want))


def derive(s: dict) -> dict:
    """Re-derive every prover-independent value of the snapshot (see the module docstring)."""
    a = s["attestation"]
    tx, idx, kh, today = bytes.fromhex(a["surveyTxId"]), a["surveyIndex"], bytes.fromhex(a["voter"]), a["today"]
    d = s["issuer"]["datum"]
    ipk, prf_base = (int(d["ipkX"]), int(d["ipkY"])), (int(d["prfBaseX"]), int(d["prfBaseY"]))
    admin, info = bytes.fromhex(d["admin"]), bytes.fromhex(d["info"])
    isk, k = int(s["testSecrets"]["issuerSecretKey"]), int(s["testSecrets"]["holderPrfKey"])
    _eq(ed_mul(isk, GEN), ipk, "ipk = [isk]·G")
    assert on_curve(ipk), "ipk on the Jubjub curve (registry Register check)"
    assert not_small_order(ipk), "ipk not of small order (registry Register check, SPEC v1.2 §6.1)"
    _eq(VERIFIER_CIRCUIT_ID.hex(), s["circuitId"], "circuit_id of the verifying key that the verifier hash embeds")
    # H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x)), checked by the registry from the Register hint.
    ipk_in = ipk_bytes(ipk)
    h_ipk, own_prf_hint = hash_to_curve_b256(ipk_in)
    _eq(h_ipk, prf_base, "registry datum (prf_base_x, prf_base_y) = H(ipk) = hash_to_curve_b256(T_IPK ‖ LE32(ipk.x))")
    prf_hint = hint_ints(s["issuer"]["prfHint"])
    _eq(verify_hint(ipk_in, prf_hint), h_ipk, "the Register hint passes the on-chain checks and yields H(ipk)")
    _eq({f: prf_hint[f] for f in HINT_FIELDS if f != "skips"},
        {f: own_prf_hint[f] for f in HINT_FIELDS if f != "skips"},
        "Register hint (all fields but the skip witnesses, which are not unique)")
    check_hint_rejections(ipk_in, prf_hint, h_ipk)
    seed_tx, seed_index = s["issuer"]["registrySeed"]
    asset = registry_asset_name(bytes.fromhex(seed_tx), seed_index)
    _eq(asset.hex(), s["issuer"]["assetName"], "registry NFT asset name")
    _eq(a["issuer"], s["issuer"]["assetName"], "attestation issuer = registry NFT asset name")
    registry_mint = registry_mint_data(s["issuer"]["registrySeed"], prf_hint)
    _eq(pd_cbor(registry_mint).hex(), s["cbor"]["registryMint"], "RegistryMint Register CBOR")
    _eq(len(admin), 28, "admin is a 28-byte key hash")
    _eq(authorization_ok(ipk, asset, admin, info), True,
        "the datum's info is the issuer's authorization of the entry (Schnorr by ipk on T_AUTH ‖ asset ‖ admin)")
    ctx = ctx_bytes(tx, idx)
    h_ctx, own_hint = hash_to_curve_b256(ctx)
    hint = hint_ints(a["h2c"])
    _eq(verify_hint(ctx, hint), h_ctx, "the hint passes the on-chain checks and yields H(ctx)")
    _eq({f: hint[f] for f in HINT_FIELDS if f != "skips"}, {f: own_hint[f] for f in HINT_FIELDS if f != "skips"},
        "hint (all fields but the skip witnesses, which are not unique)")
    check_hint_rejections(ctx, hint, h_ctx)
    nullifier = ed_mul(k, h_ctx)[0]
    _eq(nullifier, int(a["nullifier"]), "nullifier = x([K]·H(ctx))")
    stmt = statement(tx, idx, kh)
    _eq(str(stmt), s["statement"], "statement")
    _eq(circuit_id(s["verifyingKey"]).hex(), s["circuitId"], "circuit_id of the verifying key")
    public = [ipk[0], stmt, nullifier, prf_base[0], prf_base[1], h_ctx[0], h_ctx[1], today]
    _eq([str(v) for v in public], s["publicInputs"], "public inputs (SPEC §5.2 order)")
    attestation = attestation_data(a)
    datum = issuer_datum_data(d)
    vk = verifying_key_data(s["verifyingKey"])
    _eq(pd_cbor(attestation).hex(), s["cbor"]["attestation"], "Attestation CBOR")
    _eq(pd_cbor([attestation]).hex(), s["cbor"]["redeemer"], "redeemer CBOR")
    _eq(pd_cbor(datum).hex(), s["cbor"]["issuerDatum"], "IssuerDatum CBOR")
    _eq(pd_cbor(vk).hex(), s["cbor"]["verifyingKey"], "VerifyingKey CBOR")
    assert on_curve(h_ctx) and ed_mul(L, h_ctx) == IDENTITY, "H(ctx) in the prime-order subgroup"
    assert on_curve(h_ipk) and ed_mul(L, h_ipk) == IDENTITY, "H(ipk) in the prime-order subgroup"
    assert stmt < 1 << 248 and nullifier < Q and 0 <= today < 1 << 32
    return {
        "tx": tx, "index": idx, "kh": kh, "today": today, "ipk": ipk, "prf_base": prf_base, "asset": asset,
        "ipk_bytes": ipk_in, "prf_hint": prf_hint, "registry_mint": registry_mint, "admin": admin, "info": info,
        "ctx": ctx, "h_ctx": h_ctx, "hint": hint, "nullifier": nullifier, "statement": stmt, "public": public,
        "attestation": attestation, "datum": datum, "vk": vk, "isk": isk, "k": k,
        "pseudonym": ed_mul(k, prf_base)[0],
    }


# --------------------------------------------------------------------------------------------
# Vectors
# --------------------------------------------------------------------------------------------
def small_order_entry() -> dict:
    """A Register for the issuer key (0, 1), the identity (SPEC v1.2 §6.1 refuses it), with its
    true H(ipk), a hint that passes the hint checks and an authorization made without any secret
    key, so that the small-order check alone refuses the entry. (0, −1), of order 2, has the same
    ipk_x, hence the same H(ipk) and hint."""
    ipk = IDENTITY
    inp = ipk_bytes(ipk)
    h_ipk, hint = hash_to_curve_b256(inp)
    assert verify_hint(inp, hint) == h_ipk and inp == ipk_bytes((0, Q - 1))
    assert on_curve(ipk) and on_curve((0, Q - 1)) and not not_small_order(ipk) and not not_small_order((0, Q - 1))
    asset = registry_asset_name(*SMALL_ORDER_SEED)
    msg = auth_message(asset, SMALL_ORDER_ADMIN)
    # Under the identity, R = [s]·G + [e]·O = [s]·G for every e, so anyone can sign.
    info = SMALL_ORDER_NONCE.to_bytes(32, "little") + schnorr_challenge(ipk, ed_mul(SMALL_ORDER_NONCE, GEN), msg)
    assert schnorr_verify(ipk, msg, info) and not authorization_ok(ipk, asset, SMALL_ORDER_ADMIN, info)
    datum = Constr(0, [ipk[0], ipk[1], h_ipk[0], h_ipk[1], 0, SMALL_ORDER_ADMIN, info])
    redeemer = registry_mint_data((SMALL_ORDER_SEED[0].hex(), SMALL_ORDER_SEED[1]), hint)
    return {
        "registrySeed": [SMALL_ORDER_SEED[0].hex(), SMALL_ORDER_SEED[1]],
        "assetName": asset.hex(),
        "admin": SMALL_ORDER_ADMIN.hex(),
        "ipk": {"x": str(ipk[0]), "y": str(ipk[1])},
        "ipkBytesHex": inp.hex(),
        "hIpk": {"x": str(h_ipk[0]), "y": str(h_ipk[1]), "counter": hint["counter"]},
        "registerRedeemer": pd_json(redeemer),
        "registerRedeemerCborHex": pd_cbor(redeemer).hex(),
        "inlineDatum": pd_json(datum),
        "inlineDatumCborHex": pd_cbor(datum).hex(),
        "authorized": False,
    }


def build(snapshot=None):
    self_test()
    s = snapshot if snapshot is not None else json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    v = derive(s)
    today, nullifier = v["today"], v["nullifier"]
    lower_ms = today * DAY_MS + VALIDITY_START_MS
    upper_ms = lower_ms + VALIDITY_LENGTH_MS
    assert lower_ms >= today * DAY_MS and upper_ms <= (today + 1) * DAY_MS  # verifier check 4
    lower_slot, upper_slot = mainnet_slot(lower_ms // 1000), mainnet_slot(upper_ms // 1000)
    incl_slot = lower_slot + INCLUSION_DELAY_S
    incl_epoch = mainnet_epoch(incl_slot)
    assert incl_epoch <= END_EPOCH
    def_slot = incl_slot - DEFINITION_LEAD_S  # the survey definition precedes the attestation
    assert mainnet_epoch(def_slot) < END_EPOCH  # CIP-179: end_epoch > epoch of the definition

    issuer_ref = [REGISTRY_POLICY.hex(), v["asset"].hex()]
    policy = [VERIFIER_SCRIPT_HASH.hex(), s["circuitId"], [issuer_ref], 0]
    survey = {"17": [0, [{
        "0": 5,
        "1": [0, OWNER_KEYHASH.hex()],
        "2": "One-person-one-vote signal",
        "3": "Keyholder responses count once per person (key 9).",
        "4": [0, 4],
        "5": END_EPOCH,
        "6": [0],
        "7": [[1, "Do you support the proposal?", ["Yes", "No", "Abstain"]]],
        "9": policy,
    }]]}
    response = {"17": [1, [{
        "0": 5,
        "1": [v["tx"].hex(), v["index"]],
        "2": 4,
        "3": [0, v["kh"].hex()],
        "4": [[1, 0, 0]],
    }]]}
    redeemer = [v["attestation"]]
    other = other_root_hint(v["hint"])
    other_prf = other_root_hint(v["prf_hint"])

    txctx = {
        "contextType": "personhoodAttestationTxContext",
        "description": (
            "A Keyholder response to a personhood-gated survey (survey-personhood-keyholder.json), "
            "attested in the same transaction by a zero-lovelace withdrawal from the verifier's reward "
            "account. The attestation is real: its Groth16 proof was made by the reference prover and "
            "verifies under deployment.verifyingKey (tools/check_proof.py). Byte strings are lowercase "
            "hex; field elements are decimal strings in [0, q); the nullifier is also given as BE32 hex. "
            "Generated by tools/gen_vectors.py from tools/pop-core-sample.json."
        ),
        "placeholders": [
            "the owner key hash, the registry UTxO, the validity interval, slots and epochs are "
            "illustrative (slots follow mainnet's schedule); the survey reference, voting key, issuer key, "
            "registry seed, admin, authorization, today, hints, nullifier, verifying key and proof come from "
            "the reference prover; the verifier hash and the registry policy id are those of the reference "
            "scripts (deployment.scriptsSource)",
        ],
        "surveyRef": [v["tx"].hex(), v["index"]],
        "personhoodPolicy": {
            "verifier": VERIFIER_SCRIPT_HASH.hex(),
            "circuitId": s["circuitId"],
            "issuers": [issuer_ref],
            "sybilModel": 0,
        },
        "deployment": {
            "note": (
                "What a tool checks before presenting a personhood tally (CIP 'Accepted deployments'): "
                "circuitId names a verifying key from a setup it trusts; every issuer_ref names "
                "registryPolicy, the hash of a registry script that enforces the CIP's registry rules "
                "(normally the audited reference script; the reference scripts of these vectors are not "
                "audited, see scriptsSource); verifier is the hash of the reference verifier applied to "
                "(registryPolicy, verifyingKey)."
            ),
            "verifier": VERIFIER_SCRIPT_HASH.hex(),
            "verifierTemplateHash": VERIFIER_TEMPLATE_HASH.hex(),
            "registryPolicy": REGISTRY_POLICY.hex(),
            "scriptsSource": SCRIPTS_SOURCE,
            "circuitId": s["circuitId"],
            "verifyingKey": pd_json(v["vk"]),
            "verifyingKeyCborHex": pd_cbor(v["vk"]).hex(),
            "verifyingKeyOrigin": (
                "single-party setup of the reference implementation (pop-core, OS randomness): "
                "for tests only, not a ceremony"
            ),
        },
        "registryEntry": {
            "note": (
                "The registry entry that the attestation references, as its Register transaction created "
                "it: the registry checked that ipk is a point of the curve not of small order and that "
                "(prf_base_x, prf_base_y) = H(ipk) = hash_to_curve_b256(ipkBytes) with registerRedeemer's "
                "prf_hint, and info holds the issuer's authorization, a zkbk "
                "Schnorr signature by ipk on authorization.message (CIP 'Issuer registry')."
            ),
            "policyId": REGISTRY_POLICY.hex(),
            "assetName": v["asset"].hex(),
            "registrySeed": s["issuer"]["registrySeed"],
            "admin": v["admin"].hex(),
            "registerRedeemer": pd_json(v["registry_mint"]),
            "registerRedeemerCborHex": pd_cbor(v["registry_mint"]).hex(),
            "ipkBytesHex": v["ipk_bytes"].hex(),
            "hIpk": {"x": str(v["prf_base"][0]), "y": str(v["prf_base"][1]), "counter": v["prf_hint"]["counter"]},
            "authorization": {
                "message": "T_AUTH || asset_name || admin",
                "messageHex": auth_message(v["asset"], v["admin"]).hex(),
                "info": v["info"].hex(),
                "valid": True,
            },
        },
        "transaction": {
            "isValid": True,
            "requiredSigners": [v["kh"].hex()],
            "withdrawals": [{
                "stakeCredential": [1, VERIFIER_SCRIPT_HASH.hex()],
                "amount": 0,
                "redeemerTag": "reward",
                "redeemer": "attestation-redeemer.json",
                "redeemerCborHex": pd_cbor(redeemer).hex(),
            }],
            "referenceInputs": [{
                "txId": REGISTRY_UTXO[0].hex(),
                "index": REGISTRY_UTXO[1],
                "address": "any address whose payment credential is the issuer_registry script (its hash = policyId)",
                "assets": [{"policyId": REGISTRY_POLICY.hex(), "assetName": v["asset"].hex(), "quantity": 1}],
                "inlineDatum": pd_json(v["datum"]),
                "inlineDatumCborHex": pd_cbor(v["datum"]).hex(),
            }],
            "validityInterval": {
                "invalidBeforeSlot": lower_slot,
                "invalidHereafterSlot": upper_slot,
                "lowerBoundPosixMs": lower_ms,
                "upperBoundPosixMs": upper_ms,
                "upperBoundInclusive": False,
            },
            "metadata": "response-keyholder-attested.json",
            "inclusion": {"slot": incl_slot, "epoch": incl_epoch, "txIndexInBlock": 0},
        },
        "derived": {
            "today": today,
            "issuerAssetName": {
                "seed": s["issuer"]["registrySeed"],
                "formula": "blake2b_256(T_ASSET || seed_tx_id || BE2(seed_index))",
                "value": v["asset"].hex(),
            },
            "ctxBytesHex": v["ctx"].hex(),
            "hCtx": {"x": str(v["h_ctx"][0]), "y": str(v["h_ctx"][1]), "counter": v["hint"]["counter"]},
            "ipkBytesHex": v["ipk_bytes"].hex(),
            "hIpk": {"x": str(v["prf_base"][0]), "y": str(v["prf_base"][1]), "counter": v["prf_hint"]["counter"]},
            "ipk": {"x": str(v["ipk"][0]), "y": str(v["ipk"][1])},
            "statement": str(v["statement"]),
            "nullifier": str(nullifier),
            "nullifierBe32Hex": nullifier.to_bytes(32, "big").hex(),
            "publicInputsOrder": [
                "ipk.x", "statement", "nullifier", "H(ipk).x", "H(ipk).y", "H(ctx).x", "H(ctx).y", "today",
            ],
            "publicInputs": [str(x) for x in v["public"]],
        },
        "testSecrets": {
            "note": "the reference prover's sample issuer and holder keys (test values only); they let "
                    "implementations reproduce ipk, H(ipk), the pseudonym and the nullifier",
            "issuerSecretKey": s["testSecrets"]["issuerSecretKey"],
            "holderPrfKey": s["testSecrets"]["holderPrfKey"],
            "issuerPseudonym": str(v["pseudonym"]),
        },
        "surveyDefinitionPosition": {"slot": def_slot, "txIndexInBlock": 0, "epoch": mainnet_epoch(def_slot)},
        "attestationPosition": {"slot": incl_slot, "txIndexInBlock": 0, "attestationIndex": 0},
        "responseTx": {"slot": incl_slot, "txIndexInBlock": 0, "responseIndex": 0},
        "expected": {
            "attestationAccepted": True,
            "acceptanceAssumes": "a tool that accepts the deployment: it trusts the setup of "
                                 "deployment.verifyingKey (a single-party test setup) and the reference "
                                 "scripts of deployment.scriptsSource, of which registryPolicy is the "
                                 "registry and personhoodPolicy.verifier the verifier applied to "
                                 "(registryPolicy, verifyingKey)",
            "eligibleKeys": [v["kh"].hex()],
            "personhoodTally": {"question0": {"option0": 1, "option1": 0, "option2": 0}},
            "keyholderPlainCount": 1,
            "issuerEntriesAuthorized": {v["asset"].hex(): True},
        },
        "variants": [
            {"change": "transaction.isValid = false",
             "expected": "the response and the attestation are ignored; no eligible key, empty personhood tally"},
            {"change": "a later valid attestation with the same nullifier names voter kh2",
             "expected": "kh2 replaces kh as the eligible key; this response no longer counts in the personhood tally"},
            {"change": "inclusion epoch > end_epoch (%d)" % END_EPOCH,
             "expected": "attestation ignored (the response is also invalid under v5)"},
            {"change": "the attestation's transaction comes before the survey definition in chain order "
                       "(its author knew the definition's transaction id in advance)",
             "expected": "attestation ignored: it does not bind kh"},
            {"change": "the attestation's issuer is not in personhoodPolicy.issuers",
             "expected": "attestation ignored; the response stays in the plain Keyholder count only"},
            {"change": "the registry datum's (prf_base_x, prf_base_y) differs from H(ipk)",
             "expected": "cannot happen under the reference registry: Register checks prf_base against "
                         "prf_hint and Update keeps it; a tool whose optional defence-in-depth check finds "
                         "such an entry does not accept the deployment"},
            {"change": "a Register transaction for an issuer key of small order with ipk_x = 0: the identity "
                       "(0, 1), with its true H(ipk), a prf_hint that passes the hint checks, and in info a "
                       "zkbk Schnorr signature made without any secret key ((0, q - 1), of order 2, has the "
                       "same ipk_x, hence the same H(ipk) and hint)",
             "expected": "the registry refuses it: ipk is of small order (SPEC v1.2 §6.1). Accepted, it would "
                         "let anyone sign credentials, under the identity (the circuit's issuer key for "
                         "ipk.x = 0), for any number of PRF keys. info verifies as a zkbk Schnorr signature "
                         "but is not an authorization, because ipk is not in the prime-order subgroup. A tool "
                         "whose optional check finds such an entry does not accept the deployment",
             "smallOrderEntry": small_order_entry()},
            {"change": "the issuer entry is closed (its NFT burned) after this transaction",
             "expected": "no change: the attestation still counts"},
            {"change": "a copycat registry entry: the same ipk and PRF base, registered by somebody else from "
                       "another seed with another admin, with info copied from this entry",
             "expected": "the copycat entry is reported as not authorized (the copied signature covers this "
                         "entry's asset name and admin); attestations under it would count, with the same "
                         "nullifiers as under this entry",
             "copycatEntry": {"registrySeed": [COPYCAT_SEED[0].hex(), COPYCAT_SEED[1]],
                              "assetName": registry_asset_name(*COPYCAT_SEED).hex(),
                              "admin": COPYCAT_ADMIN.hex(), "info": v["info"].hex(),
                              "authorized": False}},
            {"change": "personhoodPolicy.circuitId names a verifying key the tool does not trust "
                       "(for example one from zkbk's fixed-seed test setup)",
             "expected": "deployment not accepted: no personhood tally; the plain Keyholder count is reported "
                         "with the reason"},
            {"change": "personhoodPolicy.verifier is not the reference verifier applied to "
                       "(registryPolicy, verifyingKey), for example a script that accepts every redeemer",
             "expected": "deployment not accepted: no personhood tally"},
            {"change": "the policy's issuer_ref entries name two different registry policy ids",
             "expected": "deployment not accepted: no personhood tally"},
            {"change": "the attestation uses the other root: hint x-coordinates negated, giving -H(ctx), "
                       "and the nullifier q - n, with a proof valid for those inputs",
             "expected": "the verifier's root check fails, so the transaction cannot be included with "
                         "is_valid = true",
             "otherRootHint": {"counter": other["counter"], "skips": [str(x) for x in other["skips"]],
                               **{k: str(other[k]) for k in HINT_FIELDS[2:]}},
             "otherRootNullifier": str((Q - nullifier) % Q)},
            {"change": "the Register transaction of the entry uses the other root for H(ipk): prf_hint "
                       "x-coordinates negated, datum PRF base -H(ipk)",
             "expected": "the registry's root check fails, so the entry cannot be created; with it, every "
                         "holder could prove with the key -K and obtain the nullifier q - n",
             "otherRootPrfHint": {"counter": other_prf["counter"], "skips": [str(x) for x in other_prf["skips"]],
                                  **{k: str(other_prf[k]) for k in HINT_FIELDS[2:]}}},
        ],
    }
    return {
        "survey-personhood-keyholder.json": survey,
        "response-keyholder-attested.json": response,
        "attestation-redeemer.json": pd_json(redeemer),
        "txctx-personhood-attestation.json": txctx,
    }


def dump(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="compare with the files on disk instead of writing")
    ap.add_argument("--import-pop-core", metavar="DIR", type=pathlib.Path,
                    help="refresh pop-core-sample.json from pop-core's artifacts/vectors directory DIR")
    args = ap.parse_args()
    snapshot = None
    if args.import_pop_core:
        snapshot = import_pop_core(args.import_pop_core)
    vectors = build(snapshot)  # cross-checks the (new) snapshot before anything is written
    if snapshot is not None and not args.check:
        SNAPSHOT.write_text(dump(snapshot), encoding="utf-8")
        print("wrote " + str(SNAPSHOT))
    failed = False
    for name, obj in vectors.items():
        path = EXAMPLES_DIR / name
        text = dump(obj)
        if args.check:
            ok = path.exists() and path.read_text(encoding="utf-8") == text
            print(("OK       " if ok else "MISMATCH ") + str(path))
            failed |= not ok
        else:
            path.write_text(text, encoding="utf-8")
            print("wrote " + str(path))
    h = vectors["txctx-personhood-attestation.json"]["derived"]["hCtx"]
    print("self-tests and pop-core snapshot cross-checks passed; H(ctx) counter = %d" % h["counter"])
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
