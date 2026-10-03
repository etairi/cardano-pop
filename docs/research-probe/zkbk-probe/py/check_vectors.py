#!/usr/bin/env python3
"""Independent cross-checks of out/encodings.json (written by the Rust `encodings` probe).

Pure Python, no third-party packages. Sources of truth:
  * IETF draft-irtf-cfrg-pairing-friendly-curves-11, Sec. 4.2.1 (BLS12_381 generators) and
    Appendix C (ZCash serialization), saved in refs/ietf-pfc-11.txt;
  * CIP-0381 (generator encodings as decimal byte arrays), saved in refs/cip0381.md;
  * aiken-lang/stdlib v4.0.0 g1.ak / g2.ak `generator` constants (copied below verbatim);
  * RFC 7693 Appendix B (BLAKE2s-256("abc")); Python's hashlib for Blake2s/Blake2b;
  * Jubjub parameters from ark-ed-on-bls12-381 0.5.0 (src/curves/mod.rs).
"""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
E = json.load(open(os.path.join(ROOT, "out", "encodings.json")))
ok_all = True


def check(name, cond):
    global ok_all
    ok_all &= bool(cond)
    print(("PASS " if cond else "FAIL ") + name)


# --------------------------------------------------------------------------------------------
# BLS12-381 (IETF draft, Sec. 4.2.1)
# --------------------------------------------------------------------------------------------
p = int("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", 16)
x = int("17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", 16)
y = int("08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1", 16)
x0 = int("024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8", 16)
x1 = int("13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e", 16)
y0 = int("0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801", 16)
y1 = int("0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be", 16)

# sanity: the transcribed coordinates are on E: y^2 = x^3 + 4 and E': y^2 = x^3 + 4(u+1), u^2 = -1
check("IETF G1 base point is on y^2 = x^3 + 4", (y * y - x ** 3 - 4) % p == 0)


def f2mul(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % p, (a[0] * b[1] + a[1] * b[0]) % p)


X, Y = (x0, x1), (y0, y1)
lhs = f2mul(Y, Y)
rhs = f2mul(f2mul(X, X), X)
rhs = ((rhs[0] + 4) % p, (rhs[1] + 4) % p)
check("IETF G2 base point is on y^2 = x^3 + 4(u+1)", lhs == rhs)

# coordinates printed by arkworks equal the IETF ones
check("arkworks G1 generator coordinates == IETF", int(E["g1_x"]) == x and int(E["g1_y"]) == y)
check(
    "arkworks G2 generator coordinates == IETF (c0 = x'_0, c1 = x'_1)",
    (int(E["g2_x_c0"]), int(E["g2_x_c1"]), int(E["g2_y_c0"]), int(E["g2_y_c1"])) == (x0, x1, y0, y1),
)


def sign_fp(v):
    return 1 if v > (p - 1) // 2 else 0


def sign_fp2(v0, v1):
    return sign_fp(v0) if v1 == 0 else (1 if v1 > (p - 1) // 2 else 0)


def compress_g1(xx, yy):  # IETF Appendix C.1 with C_bit = 1, I_bit = 0
    s = bytearray(xx.to_bytes(48, "big"))
    s[0] |= 0x80 | (0x20 * sign_fp(yy))
    return s.hex()


def compress_g2(xx0, xx1, yy0, yy1):
    s = bytearray(xx1.to_bytes(48, "big") + xx0.to_bytes(48, "big"))
    s[0] |= 0x80 | (0x20 * sign_fp2(yy0, yy1))
    return s.hex()


ietf_g1 = compress_g1(x, y)
ietf_g2 = compress_g2(x0, x1, y0, y1)
ietf_neg_g1 = compress_g1(x, (-y) % p)
ietf_neg_g2 = compress_g2(x0, x1, (-y0) % p, (-y1) % p)
print("IETF-derived G1 generator compressed:", ietf_g1)
print("IETF-derived G2 generator compressed:", ietf_g2)

# CIP-0381 byte arrays
cip = open(os.path.join(ROOT, "refs", "cip0381.md")).read()
arrays = re.findall(r"```\s*\n\[([0-9,\s]+)\]\s*\n```", cip)
cip_g1 = bytes(int(v) for v in arrays[0].replace("\n", " ").split(",")).hex()
cip_g2 = bytes(int(v) for v in arrays[1].replace("\n", " ").split(",")).hex()

# aiken-lang/stdlib v4.0.0, lib/aiken/crypto/bls12_381/g1.ak and g2.ak (`pub const generator`)
aiken_g1 = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
aiken_g2 = (
    "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
    "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
)
check("G1: arkworks == IETF Appendix C == CIP-0381 == aiken stdlib",
      E["g1_compressed"] == ietf_g1 == cip_g1 == aiken_g1)
check("G2: arkworks == IETF Appendix C == CIP-0381 == aiken stdlib",
      E["g2_compressed"] == ietf_g2 == cip_g2 == aiken_g2)
check("-G1 (sign bit 0x20): arkworks == IETF", E["neg_g1_compressed"] == ietf_neg_g1)
check("-G2 (sign bit 0x20): arkworks == IETF", E["neg_g2_compressed"] == ietf_neg_g2)
check("G1 identity compressed == 0xc0 || 0^47", E["g1_zero_compressed"] == "c0" + "00" * 47)
check("G2 identity compressed == 0xc0 || 0^95", E["g2_zero_compressed"] == "c0" + "00" * 95)
check("G1 uncompressed == x BE48 || y BE48 (no flag bits)",
      E["g1_uncompressed"] == x.to_bytes(48, "big").hex() + y.to_bytes(48, "big").hex())

# --------------------------------------------------------------------------------------------
# Jubjub (ark-ed-on-bls12-381 0.5.0): a = -1, d, base field = BLS12-381 Fr, cofactor 8
# --------------------------------------------------------------------------------------------
q = int("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)
rj = 6554484396890773809930967563523245729705921265872317281365359162392183254199
A = q - 1
D = 19257038036680949359750312669786877991949435402254120286184196891950884077233
GX = 8076246640662884909881801758704306714034609987455869804520522091855516602923
GY = 13262374693698910701929044844600465831413122818447359594527400194675274060458
check("Jubjub scalar modulus matches arkworks", int(E["jubjub_scalar_modulus"]) == rj)
check("Jubjub d == -(10240/10241)", D == (-10240 * pow(10241, -1, q)) % q)


def on_curve(P):
    x_, y_ = P
    return (A * x_ * x_ + y_ * y_ - 1 - D * x_ * x_ * y_ * y_) % q == 0


def add(P, Q):
    (x1_, y1_), (x2_, y2_) = P, Q
    t = D * x1_ * x2_ * y1_ * y2_ % q
    x3 = (x1_ * y2_ + y1_ * x2_) * pow(1 + t, -1, q) % q
    y3 = (y1_ * y2_ - A * x1_ * x2_) * pow(1 - t, -1, q) % q
    return (x3, y3)


def mul(k, P):
    R = (0, 1)
    while k:
        if k & 1:
            R = add(R, P)
        P = add(P, P)
        k >>= 1
    return R


def sqrt_mod(n):  # Tonelli-Shanks
    n %= q
    if n == 0:
        return 0
    if pow(n, (q - 1) // 2, q) != 1:
        return None
    s, t = 0, q - 1
    while t % 2 == 0:
        s, t = s + 1, t // 2
    z = 2
    while pow(z, (q - 1) // 2, q) != q - 1:
        z += 1
    m, c, tt, r = s, pow(z, t, q), pow(n, t, q), pow(n, (t + 1) // 2, q)
    while tt != 1:
        i, t2 = 0, tt
        while t2 != 1:
            t2, i = t2 * t2 % q, i + 1
        b = pow(c, 1 << (m - i - 1), q)
        m, c, tt, r = i, b * b % q, tt * b * b % q, r * b % q
    return r


G = (GX, GY)
check("Jubjub generator on curve and equal to arkworks'",
      on_curve(G) and (int(E["jubjub_gen_x"]), int(E["jubjub_gen_y"])) == G)
check("Jubjub generator has order r_J", mul(rj, G) == (0, 1))

DOMAIN = b"fp-snark/prf/ddh/hash-to-curve/v1"


def hash_to_curve(inp):
    counter = 0
    while True:
        h = hashlib.blake2b(digest_size=64)
        h.update(DOMAIN + len(inp).to_bytes(8, "little") + inp + counter.to_bytes(4, "little"))
        d = h.digest()
        yy = int.from_bytes(d[:63], "little") % q
        greatest = d[63] & 1 == 1
        x2 = (1 - yy * yy) * pow((A - D * yy * yy) % q, -1, q) % q
        xx = sqrt_mod(x2)
        if xx is not None:
            lo, hi = sorted([xx, (-xx) % q])
            P = (hi if greatest else lo, yy)
            P = mul(8, P)
            if P != (0, 1):
                return P, counter
        counter += 1


for item in E["hash_to_curve"]:
    P, ctr = hash_to_curve(bytes.fromhex(item["input_hex"]))
    check(f"hash_to_curve({item['name']!r}) independent re-implementation == arkworks (counter={ctr})",
          P == (int(item["x"]), int(item["y"])) and mul(rj, P) == (0, 1))

K = int(E["prf_key"])
check("PRF key = from_le_bytes_mod_order([42;32]) mod r_J", K == int.from_bytes(bytes([42] * 32), "little") % rj)
Pctx, _ = hash_to_curve(b"example.org/forum")
check("PRF(K, ctx) = x([K]H(ctx)) independent == arkworks", mul(K, Pctx)[0] == int(E["prf_ctx_output"]))

# --------------------------------------------------------------------------------------------
# Schnorr over Jubjub, independent verification: e == Blake2s(pk.x||pk.y||R.x||R.y||msg), LE32 each,
# R = [s]G + [e mod r_J]pk
# --------------------------------------------------------------------------------------------
def le32(v):
    return v.to_bytes(32, "little")


for who, pkx, pky, msgk, sk, ek in [
    ("issuer", "schnorr_issuer_pk_x", "schnorr_issuer_pk_y", "schnorr_msg_hex", "schnorr_s", "schnorr_e_hex"),
    ("holder", "schnorr_holder_pk_x", "schnorr_holder_pk_y", "schnorr_holder_msg_hex", "schnorr_holder_s", "schnorr_holder_e_hex"),
]:
    PK = (int(E[pkx]), int(E[pky]))
    s_ = int(E[sk])
    e_ = bytes.fromhex(E[ek])
    R = add(mul(s_, G), mul(int.from_bytes(e_, "little") % rj, PK))
    digest = hashlib.blake2s(le32(PK[0]) + le32(PK[1]) + le32(R[0]) + le32(R[1]) + bytes.fromhex(E[msgk])).digest()
    check(f"Schnorr {who} signature verifies with an independent implementation", digest == e_)
sig = bytes.fromhex(E["schnorr_sig_bytes_hex"])
check("Signature CanonicalSerialize = s LE32 || e (64 bytes)",
      len(sig) == 64 and sig[:32] == le32(int(E["schnorr_s"])) and sig[32:].hex() == E["schnorr_e_hex"])
check("utils::serialize(pk) = pk.x LE32 || pk.y LE32",
      E["schnorr_pk_utils_serialize_hex"] == (le32(int(E["schnorr_issuer_pk_x"])) + le32(int(E["schnorr_issuer_pk_y"]))).hex())
# arkworks compressed TE point: y LE32 with the 'x is lexicographically largest' flag in the top bit
pkx_i, pky_i = int(E["schnorr_issuer_pk_x"]), int(E["schnorr_issuer_pk_y"])
comp = bytearray(le32(pky_i))
if pkx_i > (q - 1) // 2:
    comp[31] |= 0x80
check("Jubjub compressed point = y LE32 | (x > (q-1)/2) << 255", comp.hex() == E["schnorr_pk_compressed_hex"])

# --------------------------------------------------------------------------------------------
# Merkle/credential message layout
# --------------------------------------------------------------------------------------------
msg = bytes.fromhex(E["issuer_message_hex"])
check("issuer message = b'PHC/v1\\0\\0' || root.x LE32 || root.y LE32",
      msg == b"PHC/v1\x00\x00" + le32(int(E["root_x"])) + le32(int(E["root_y"])))

# --------------------------------------------------------------------------------------------
# Blake2s random oracle: RFC 7693 Appendix B test vector
# --------------------------------------------------------------------------------------------
rfc = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
check("fp-snark RO(b'abc') == RFC 7693 BLAKE2s-256('abc') == hashlib.blake2s",
      E["ro_blake2s_abc"] == rfc == hashlib.blake2s(b"abc").hexdigest())

print("\nALL PASS" if ok_all else "\nSOME CHECKS FAILED")
sys.exit(0 if ok_all else 1)
