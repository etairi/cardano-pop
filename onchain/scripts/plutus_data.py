#!/usr/bin/env python3
"""Plutus Data helpers (stdlib only): CBOR encoding, the textual form `aiken uplc eval` accepts,
script hashes and CIP-19 addresses. Also a CLI producing the parameter CBOR that
`aiken blueprint apply` takes.

CBOR follows what cardano-node and Aiken's `serialise_data` emit (checked byte for byte by the
Aiken tests `vk_parameter_cbor_matches_serialise_data`, `redeemer_cbor_matches_serialise_data`,
`issuer_datum_cbor_matches_serialise_data`, `register_redeemer_cbor_matches_serialise_data` and
`policy_parameter_cbor` in lib/pop/cbor.test.ak):
  * byte strings longer than 64 bytes: indefinite-length, chunks of <= 64 bytes (SPEC §2.3);
  * integers outside the 64-bit range: bignum tags 2 / 3;
  * Constr i: tag 121+i (i < 7), 1280+(i-7) (7 <= i < 128), else tag 102 [i, fields];
  * non-empty lists: indefinite-length arrays; maps: definite-length.

Usage:
    plutus_data.py policy-cbor <28-byte-hex>          # CBOR of a PolicyId parameter
    plutus_data.py check-vk <vk.json>                 # SPEC §6.2 shape of a verifying key (see check_vk)
    plutus_data.py vk-cbor <vk.json>                  # CBOR of a VerifyingKey parameter (SPEC §6.2)
    plutus_data.py reward-address <script-hash> [--mainnet]
    plutus_data.py script-hash <compiledCode-hex>     # PlutusV3: blake2b_224(0x03 || code)
    plutus_data.py circuit-id <vk.json>               # SPEC §2.3 circuit_id of a verifying key

vk.json: {"alpha": hex48, "beta": hex96, "gamma": hex96, "delta": hex96, "ic": [hex48 x 9]}
(compressed points, arkworks `serialize_compressed`). `vk-cbor` and `circuit-id` run `check_vk`
first and exit with an error if the key does not have the shape pop_attest needs.
"""
import hashlib
import json
import sys


# ------------------------------------------------------------------------------- data model
class Constr:
    def __init__(self, index: int, fields: list):
        self.index, self.fields = index, list(fields)

    def __repr__(self):
        return f"Constr({self.index}, {self.fields!r})"


class Map:
    def __init__(self, pairs):
        self.pairs = list(pairs)


FALSE, TRUE = Constr(0, []), Constr(1, [])
NOTHING = Constr(1, [])


def just(x):
    return Constr(0, [x])


# ------------------------------------------------------------------------------- CBOR
def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([(major << 5) | extra]) + n.to_bytes(size, "big")
    raise ValueError("too large")


def _bytes(b: bytes) -> bytes:
    if len(b) <= 64:
        return _head(2, len(b)) + b
    return b"\x5f" + b"".join(_head(2, len(b[i:i + 64])) + b[i:i + 64] for i in range(0, len(b), 64)) + b"\xff"


def cbor(x) -> bytes:
    if isinstance(x, bool):
        raise TypeError("use Constr(0/1, []) for Bool")
    if isinstance(x, int):
        if 0 <= x < 1 << 64:
            return _head(0, x)
        if -(1 << 64) <= x < 0:
            return _head(1, -1 - x)
        if x > 0:
            return b"\xc2" + _bytes(x.to_bytes((x.bit_length() + 7) // 8, "big"))
        y = -1 - x
        return b"\xc3" + _bytes(y.to_bytes((y.bit_length() + 7) // 8, "big"))
    if isinstance(x, (bytes, bytearray)):
        return _bytes(bytes(x))
    if isinstance(x, list):
        return b"\x80" if not x else b"\x9f" + b"".join(cbor(e) for e in x) + b"\xff"
    if isinstance(x, Map):
        return _head(5, len(x.pairs)) + b"".join(cbor(k) + cbor(v) for k, v in x.pairs)
    if isinstance(x, Constr):
        if x.index < 7:
            return _head(6, 121 + x.index) + cbor(x.fields)
        if x.index < 128:
            return _head(6, 1280 + x.index - 7) + cbor(x.fields)
        return _head(6, 102) + b"\x82" + cbor(x.index) + cbor(x.fields)
    raise TypeError(type(x))


# ------------------------------------------------------------------------------- textual (uplc)
def text(x) -> str:
    """Plutus Data in the syntax of `aiken uplc eval` arguments: I n, B #hex, List [..], Map [..], Constr n [..]."""
    if isinstance(x, bool):
        raise TypeError("use Constr(0/1, []) for Bool")
    if isinstance(x, int):
        return f"I {x}"
    if isinstance(x, (bytes, bytearray)):
        return f"B #{bytes(x).hex()}"
    if isinstance(x, list):
        return "List [" + ", ".join(text(e) for e in x) + "]"
    if isinstance(x, Map):
        return "Map [" + ", ".join(f"({text(k)}, {text(v)})" for k, v in x.pairs) + "]"
    if isinstance(x, Constr):
        return f"Constr {x.index} [" + ", ".join(text(e) for e in x.fields) + "]"
    raise TypeError(type(x))


# ------------------------------------------------------------------------------- SPEC §6 types
def verifying_key(vk: dict) -> Constr:
    """VerifyingKey = Constr 0 [alpha, beta, gamma, delta, ic] (compressed points as bytes)."""
    return Constr(0, [bytes.fromhex(vk["alpha"]), bytes.fromhex(vk["beta"]), bytes.fromhex(vk["gamma"]),
                      bytes.fromhex(vk["delta"]), [bytes.fromhex(p) for p in vk["ic"]]])


def h2c_hint(h: dict) -> Constr:
    return Constr(0, [h["counter"], list(h["skips"]), h["x"], h["x2"], h["y2"], h["x4"], h["y4"], h["x8"], h["y8"]])


def attestation(a: dict) -> Constr:
    return Constr(0, [bytes.fromhex(a["survey_tx_id"]), a["survey_index"], bytes.fromhex(a["issuer"]),
                      bytes.fromhex(a["voter"]), a["today"], a["nullifier"], h2c_hint(a["h2c"]),
                      bytes.fromhex(a["proof_a"]), bytes.fromhex(a["proof_b"]), bytes.fromhex(a["proof_c"])])


def issuer_datum(d: dict) -> Constr:
    return Constr(0, [d["ipk_x"], d["ipk_y"], d["prf_base_x"], d["prf_base_y"], d["revocation_root"],
                      bytes.fromhex(d["admin"]), bytes.fromhex(d["info"])])


def output_reference(transaction_id: str, output_index: int) -> Constr:
    """OutputReference = Constr 0 [transaction_id (32 B), output_index]."""
    return Constr(0, [bytes.fromhex(transaction_id), output_index])


def register_redeemer(seed: dict, prf_hint: dict) -> Constr:
    """RegistryMint.Register { seed, prf_hint } = Constr 0 [OutputReference, H2CHint] (SPEC v1.1 §6.1);
    `seed` = {"transaction_id": hex, "output_index": int}, `prf_hint` = the H(ipk) hint."""
    return Constr(0, [output_reference(seed["transaction_id"], seed["output_index"]), h2c_hint(prf_hint)])


RETIRE = Constr(1, [])  # RegistryMint.Retire
UPDATE, CLOSE = Constr(0, []), Constr(1, [])  # RegistrySpend


# ------------------------------------------------------------------------------- detailed JSON
def from_detailed_json(j):
    """Plutus Data from cardano-cli's detailed JSON schema (`--script-data-file`), the format of
    pop-core's artifacts/vectors/{redeemer,issuer_datum,register_redeemer}.json:
    {"int": n} | {"bytes": hex} | {"list": [..]} | {"map": [{"k": .., "v": ..}]} |
    {"constructor": i, "fields": [..]}."""
    if not isinstance(j, dict):
        raise ValueError(f"not a detailed-schema value: {j!r}")
    if set(j) == {"int"}:
        if not isinstance(j["int"], int) or isinstance(j["int"], bool):
            raise ValueError(f"not an integer: {j!r}")
        return j["int"]
    if set(j) == {"bytes"}:
        return bytes.fromhex(j["bytes"])
    if set(j) == {"list"}:
        return [from_detailed_json(e) for e in j["list"]]
    if set(j) == {"map"}:
        return Map((from_detailed_json(e["k"]), from_detailed_json(e["v"])) for e in j["map"])
    if set(j) == {"constructor", "fields"}:
        return Constr(j["constructor"], [from_detailed_json(e) for e in j["fields"]])
    raise ValueError(f"not a detailed-schema value: {j!r}")


# ------------------------------------------------------------------------------- key shape
ATTEST_PUBLIC_INPUTS = 8  # SPEC §5.2


class VkError(ValueError):
    pass


def check_vk(vk: dict, public_inputs: int = ATTEST_PUBLIC_INPUTS) -> None:
    """Raises VkError unless `vk` has the shape pop_attest requires (SPEC §6.2): `alpha` and every
    IC point 48 bytes (compressed G1), `beta`, `gamma`, `delta` 96 bytes (compressed G2), exactly
    `public_inputs + 1` = 9 IC points, and every point in compressed form (flag bit 0x80) and not
    the point at infinity (flag bit 0x40). An honest setup never yields an infinite point here,
    and two of them would be fatal: `gamma` = O makes e(vk_x, gamma) = 1, so no public input
    would matter, and `ic_i` = O (i >= 1) leaves public input i - 1 out of vk_x, i.e. unbound.

    A key of another shape deploys a pop_attest that rejects every attestation (`attest.verify_all`
    requires exactly 9 IC points) and yields a circuit_id that CIP-179 key 9 would commit to. This
    checks lengths and flags only; whether the bytes decompress to subgroup points is checked by
    the chain (`bls12_381_G1/G2_uncompress`) and by the Aiken tests of the key."""
    def point(name, hexstr, size):
        try:
            b = bytes.fromhex(hexstr)
        except (TypeError, ValueError) as e:
            raise VkError(f"{name}: not hex ({e})")
        if len(b) != size:
            raise VkError(f"{name}: {len(b)} bytes, expected {size} (compressed {'G1' if size == 48 else 'G2'})")
        if not b[0] & 0x80:
            raise VkError(f"{name}: compression flag (0x80) not set")
        if b[0] & 0x40:
            raise VkError(f"{name}: the point at infinity")

    missing = [k for k in ("alpha", "beta", "gamma", "delta", "ic") if k not in vk]
    if missing:
        raise VkError(f"missing fields: {missing}")
    point("alpha", vk["alpha"], 48)
    for k in ("beta", "gamma", "delta"):
        point(k, vk[k], 96)
    if not isinstance(vk["ic"], list) or len(vk["ic"]) != public_inputs + 1:
        n = len(vk["ic"]) if isinstance(vk["ic"], list) else "no list of"
        raise VkError(f"ic: {n} points, expected {public_inputs + 1} ({public_inputs} public inputs, SPEC §5.2)")
    for i, p in enumerate(vk["ic"]):
        point(f"ic[{i}]", p, 48)


def load_checked_vk(path: str) -> dict:
    vk = json.load(open(path))
    try:
        check_vk(vk)
    except VkError as e:
        raise SystemExit(f"{path}: not a pop_attest verifying key: {e}")
    return vk


# ------------------------------------------------------------------------------- hashes, bech32
def circuit_id(vk: dict) -> str:
    """SPEC §2.3: B256(alpha || beta || gamma || delta || BE2(n) || ic_0 || ... || ic_n), compressed
    points, n = number of public inputs = len(ic) - 1."""
    n = len(vk["ic"]) - 1
    data = b"".join(bytes.fromhex(vk[k]) for k in ("alpha", "beta", "gamma", "delta"))
    data += n.to_bytes(2, "big") + b"".join(bytes.fromhex(p) for p in vk["ic"])
    return hashlib.blake2b(data, digest_size=32).hexdigest()


def script_hash_v3(compiled_code_hex: str) -> str:
    """PlutusV3 script hash = blake2b_224(0x03 || script bytes), script bytes = blueprint compiledCode."""
    return hashlib.blake2b(b"\x03" + bytes.fromhex(compiled_code_hex), digest_size=28).hexdigest()


_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def bech32_encode(hrp: str, payload: bytes) -> str:
    acc, bits, data = 0, 0, []
    for byte in payload:
        acc, bits = (acc << 8) | byte, bits + 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(hrp_exp + data + [0] * 6) ^ 1
    return hrp + "1" + "".join(_CHARSET[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def script_reward_address(script_hash_hex: str, mainnet: bool = False) -> str:
    """CIP-19 reward address with a script stake credential (header 0xF0 testnet / 0xF1 mainnet)."""
    return bech32_encode("stake" if mainnet else "stake_test",
                         bytes([0xF1 if mainnet else 0xF0]) + bytes.fromhex(script_hash_hex))


def script_enterprise_address(script_hash_hex: str, mainnet: bool = False) -> str:
    """CIP-19 enterprise address with a script payment credential (header 0x70 / 0x71)."""
    return bech32_encode("addr" if mainnet else "addr_test",
                         bytes([0x71 if mainnet else 0x70]) + bytes.fromhex(script_hash_hex))


# ------------------------------------------------------------------------------- CLI
def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "policy-cbor":
        b = bytes.fromhex(argv[2])
        if len(b) != 28:
            raise SystemExit("a policy id is 28 bytes")
        print(cbor(b).hex())
    elif cmd == "check-vk":
        load_checked_vk(argv[2])
        print("ok")
    elif cmd == "vk-cbor":
        print(cbor(verifying_key(load_checked_vk(argv[2]))).hex())
    elif cmd == "reward-address":
        print(script_reward_address(argv[2], "--mainnet" in argv))
    elif cmd == "script-hash":
        print(script_hash_v3(argv[2]))
    elif cmd == "circuit-id":
        print(circuit_id(load_checked_vk(argv[2])))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
