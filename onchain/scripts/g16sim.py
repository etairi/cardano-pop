#!/usr/bin/env python3
"""TEST-ONLY Groth16/BLS12-381 verifying keys and *simulated* proofs with a known trapdoor.

Purpose: exercise `pop_attest` end to end (all checks pass, then each one fails on its own) before
the real attestation circuit exists. A Groth16 verifier only checks

    e(A, B) = e(alpha, beta) * e(vk_x, gamma) * e(C, delta),   vk_x = ic_0 + sum_i x_i * ic_{i+1},

so whoever knows the discrete logs (alpha, beta, gamma, delta, ic_i) can produce an accepting
"proof" for ANY public inputs: pick a, b and solve a*b = alpha*beta + L*gamma + c*delta for c, with
L = ic_0 + sum x_i ic_{i+1}. The verifying keys produced here therefore prove NOTHING and must never
be deployed; their only use is to test the on-chain plumbing (public-input derivation and order,
encodings, budgets). Verification cost does not depend on how the proof was made, only on the
number of public inputs and their sizes.

Plain Python integers. Points are emitted in the ZCash/IETF compressed format (arkworks
`serialize_compressed`, Plutus `bls12_381_G1/G2_uncompress`).
"""
import hashlib

# ---------------------------------------------------------------------------- BLS12-381 constants
P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001  # scalar field order
G1_GEN = (
    0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
    0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1,
)
G2_GEN = (
    (0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8,
     0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E),
    (0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801,
     0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE),
)
# Compressed generators (aiken stdlib v4.0.0 g1.generator / g2.generator, CIP-0381).
G1_GEN_COMPRESSED = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
G2_GEN_COMPRESSED = ("93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
                     "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8")


# ---------------------------------------------------------------------------- fields
class Fp2:
    """F_p[u] / (u^2 + 1); c0 + c1*u."""

    __slots__ = ("c0", "c1")

    def __init__(self, c0, c1=0):
        self.c0, self.c1 = c0 % P, c1 % P

    def __add__(self, o):
        o = _fp2(o)
        return Fp2(self.c0 + o.c0, self.c1 + o.c1)

    def __sub__(self, o):
        o = _fp2(o)
        return Fp2(self.c0 - o.c0, self.c1 - o.c1)

    def __mul__(self, o):
        o = _fp2(o)
        return Fp2(self.c0 * o.c0 - self.c1 * o.c1, self.c0 * o.c1 + self.c1 * o.c0)

    __rmul__ = __mul__

    def __neg__(self):
        return Fp2(-self.c0, -self.c1)

    def __eq__(self, o):
        o = _fp2(o)
        return self.c0 == o.c0 and self.c1 == o.c1

    def inv(self):
        n = pow(self.c0 * self.c0 + self.c1 * self.c1, -1, P)
        return Fp2(self.c0 * n, -self.c1 * n)

    def is_zero(self):
        return self.c0 == 0 and self.c1 == 0


def _fp2(v):
    return v if isinstance(v, Fp2) else Fp2(v)


class Fp:
    """Thin F_p wrapper with the same interface as Fp2 (so curve code is shared)."""

    __slots__ = ("v",)

    def __init__(self, v):
        self.v = v % P

    def __add__(self, o):
        return Fp(self.v + _fp(o).v)

    def __sub__(self, o):
        return Fp(self.v - _fp(o).v)

    def __mul__(self, o):
        return Fp(self.v * _fp(o).v)

    __rmul__ = __mul__

    def __neg__(self):
        return Fp(-self.v)

    def __eq__(self, o):
        return self.v == _fp(o).v

    def inv(self):
        return Fp(pow(self.v, -1, P))

    def is_zero(self):
        return self.v == 0


def _fp(v):
    return v if isinstance(v, Fp) else Fp(v)


# ---------------------------------------------------------------------------- curves (affine, y^2 = x^3 + b)
INF = None


def ec_add(p1, p2):
    if p1 is INF:
        return p2
    if p2 is INF:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2).is_zero():
            return INF
        lam = (3 * x1 * x1) * (2 * y1).inv()
    else:
        lam = (y2 - y1) * (x2 - x1).inv()
    x3 = lam * lam - x1 - x2
    return (x3, lam * (x1 - x3) - y1)


def ec_mul(k, p):
    """[k]p by double-and-add; k >= 0 is NOT reduced (so [R]G = INF is a real check)."""
    assert k >= 0
    acc = INF
    while k:
        if k & 1:
            acc = ec_add(acc, p)
        p = ec_add(p, p)
        k >>= 1
    return acc


G1 = (Fp(G1_GEN[0]), Fp(G1_GEN[1]))
G2 = (Fp2(*G2_GEN[0]), Fp2(*G2_GEN[1]))


def on_g1(p):
    x, y = p
    return y * y == x * x * x + 4


def on_g2(p):
    x, y = p
    return y * y == x * x * x + Fp2(4, 4)


# ---------------------------------------------------------------------------- ZCash compression
def _sign_fp(v):
    return v > (P - 1) // 2


def compress_g1(p) -> str:
    if p is INF:
        return "c0" + "00" * 47
    x, y = p
    b = bytearray(x.v.to_bytes(48, "big"))
    b[0] |= 0x80 | (0x20 if _sign_fp(y.v) else 0)
    return b.hex()


def compress_g2(p) -> str:
    if p is INF:
        return "c0" + "00" * 95
    x, y = p
    b = bytearray(x.c1.to_bytes(48, "big") + x.c0.to_bytes(48, "big"))
    # lexicographically largest y in F_p2: compare c1, then c0 if c1 == 0 (zkcrypto/bls12_381)
    largest = _sign_fp(y.c1) if y.c1 != 0 else _sign_fp(y.c0)
    b[0] |= 0x80 | (0x20 if largest else 0)
    return b.hex()


# ---------------------------------------------------------------------------- deterministic scalars
def scalar_stream(seed: bytes):
    """Deterministic scalars in [1, R): SHA-512(seed || counter) mod R (test vectors only)."""
    i = 0
    while True:
        v = int.from_bytes(hashlib.sha512(seed + i.to_bytes(4, "big")).digest(), "big") % R
        i += 1
        if v:
            yield v


class SimSetup:
    """Groth16 VK with known trapdoor for `n` public inputs."""

    def __init__(self, n: int, seed: bytes):
        s = scalar_stream(b"cip179-pop/g16sim/v1/" + seed)
        self.n = n
        self.alpha, self.beta, self.gamma, self.delta = next(s), next(s), next(s), next(s)
        self.ic = [next(s) for _ in range(n + 1)]
        self._s = s

    def vk_hex(self) -> dict:
        return {
            "alpha": compress_g1(ec_mul(self.alpha, G1)),
            "beta": compress_g2(ec_mul(self.beta, G2)),
            "gamma": compress_g2(ec_mul(self.gamma, G2)),
            "delta": compress_g2(ec_mul(self.delta, G2)),
            "ic": [compress_g1(ec_mul(k, G1)) for k in self.ic],
        }

    def prove(self, inputs) -> dict:
        """Simulated proof: e(A,B) = e(G1,G2)^(ab) with ab = alpha*beta + L*gamma + c*delta."""
        assert len(inputs) == self.n
        lin = (self.ic[0] + sum(x * k for x, k in zip(inputs, self.ic[1:]))) % R
        a, b = next(self._s), next(self._s)
        c = (a * b - self.alpha * self.beta - lin * self.gamma) * pow(self.delta, -1, R) % R
        return {"a": compress_g1(ec_mul(a, G1)), "b": compress_g2(ec_mul(b, G2)), "c": compress_g1(ec_mul(c, G1))}


def self_test() -> bool:
    ok = compress_g1(G1) == G1_GEN_COMPRESSED and compress_g2(G2) == G2_GEN_COMPRESSED
    ok &= on_g1(G1) and on_g2(G2)
    ok &= ec_mul(R, G1) is INF and ec_mul(R, G2) is INF
    ok &= on_g2(ec_mul(12345, G2)) and on_g1(ec_mul(12345, G1))
    return ok


if __name__ == "__main__":
    print("g16sim self-test:", "PASS" if self_test() else "FAIL")
