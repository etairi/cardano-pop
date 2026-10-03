#!/usr/bin/env python3
"""Helpers for the parts of the end-to-end demo that the `pop` tool deliberately does NOT do,
because they model misbehaving clients rather than the honest flow:

  * `plain-response`: the label-17 CBOR of a bare CIP-179 v5 Keyholder response, with NO personhood
    attestation. This is what a naive Sybil wallet submits: it is a valid CIP-179 v5 response
    (counted in the role tally), but the personhood rule (SPEC.md §8) excludes it because no
    attestation binds its key to a nullifier. `pop vote prepare` always builds an attestation, so
    there is no `pop` command for this; the encoder here matches the devnet's verified helper
    (devnet/verify/cip179_cbor.py) byte for byte.

  * `tamper-redeemer`: a `pop_attest` withdraw redeemer taken from a real vote package, with the
    nullifier bumped (by `q`, so it fails the on-chain range check `0 <= nullifier < q`, or by 1,
    so it stays in range but no longer matches the Groth16 proof). Used to show that the script
    rejects a forged second nullifier for the same credential (SPEC.md §2.3, §6.2 item 2). The
    redeemer is rebuilt from the package's own attestation entry with the on-chain Plutus-data
    encoder (onchain/scripts/plutus_data.py) and is checked to reproduce the package's redeemer
    byte for byte BEFORE the nullifier is changed, so the only difference is the tampering.

  * `fake-redeemer`: an attestation-shaped redeemer `[entry]` with another voter and nullifier,
    for a withdrawal from a script that accepts anything (`rogue-script`). The ledger accepts the
    transaction; the tally must not mistake the redeemer for one of `pop_attest`'s.

  * `two-entry-redeemer`: the redeemer `[entry of package 1, entry of package 2]`, for a
    transaction whose `pop_attest` run fails on the second entry (its voter does not sign) and that
    is submitted with `is_valid = false` (SPEC.md §8 rule 1: the tally ignores such transactions).

  * `build-invalid`: rebuilds a `pop relay build` transaction with `cardano-cli conway transaction
    build-raw --script-invalid` and another withdraw redeemer, with explicit execution units, fee
    and collateral (`transaction build` evaluates the scripts and refuses a failing one). Submitted,
    the node accepts it as phase-2-invalid and takes the collateral; its metadata stays in the block.

  * `rogue-script`: a Plutus V3 script that always succeeds, `[(lam _ (lam ctx ())) (con integer k)]`,
    with the smallest `k` whose script hash sorts BEFORE a given hash by bytes while its reward
    account sorts AFTER that hash's reward account as a bech32 string. In a transaction with both
    withdrawals the rogue one then has redeemer index 0 in the ledger's order of reward accounts
    (bytes), while an implementation that iterated Ogmios' withdrawals object in key order (as a
    JSON map sorted by key, such as serde_json's default, does) would give index 0 to the other
    script: the case that tells the two apart.

  * `register-entry`: the files and `cardano-cli conway transaction build` arguments of an
    `issuer_registry` Register (SPEC v1.2 §6.1) for the issuer key `--key`: `identity` (0, 1) or
    `order2` (0, q - 1), the two keys of small order with x = 0, under which the circuit's issuer
    key is the identity and anyone can sign; or `prime`, a key of prime order (the control). Every
    other part is what an honest registration has: the true H(ipk) = hash_to_curve_b256(T_IPK ||
    LE32(ipk_x)) with a valid hint (both from onchain/scripts/h2c_ref.py), datum integers in
    [0, q), a 28-byte admin that signs, the one-shot NFT named after the spent seed UTxO, and an
    output at the registry script holding only that NFT, with the inline datum and the minimum
    ADA. The datum and the redeemer are detailed-schema JSON files for cardano-cli. Before writing
    anything it evaluates the Register datum rules in Python, in the order of
    onchain/lib/pop/registry.ak `register_ok`, and refuses unless exactly "ipk not of small order"
    fails for `identity` and `order2` and nothing fails for `prime`. `pop` cannot build such a
    transaction: pop-core refuses keys of small order before anything is built.

stdlib only (plus the on-chain project's plutus_data.py and h2c_ref.py). Python never writes
bytecode for these imports (sys.dont_write_bytecode), so nothing is created under onchain/. Usage:
    adversary.py plain-response     --survey TXID[#INDEX] --kh HEX28 --option N [--out FILE]
    adversary.py tamper-redeemer    --package FILE --bump {q,one} [--out FILE]
    adversary.py fake-redeemer      --package FILE --voter HEX28 --nullifier N [--out FILE]
    adversary.py two-entry-redeemer --package FILE --package2 FILE [--out FILE]
    adversary.py rogue-script       --below HEX28 --out FILE.plutus
    adversary.py build-invalid      --build-args FILE --redeemer FILE --pp FILE --out FILE
    adversary.py register-entry     --key {identity,order2,prime} --seed TXIN --wallet FILE
                                    --deployment FILE --pp FILE --out-dir DIR
Without --out the CBOR is written to stdout as hex.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys

sys.dont_write_bytecode = True

# SPEC.md: BLS12-381 Fr = Jubjub base field modulus.
Q = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


def _onchain_scripts() -> None:
    """Puts onchain/scripts on the import path (read-only; no bytecode is written)."""
    here = os.path.dirname(os.path.realpath(__file__))
    path = os.path.join(here, "..", "..", "onchain", "scripts")
    if path not in sys.path:
        sys.path.insert(0, path)


def _plutus_data():
    """The on-chain project's Plutus-data encoder."""
    _onchain_scripts()
    import plutus_data  # noqa: E402

    return plutus_data


def _h2c_ref():
    """The on-chain project's independent reference of SPEC §2.2 and of the Jubjub arithmetic."""
    _onchain_scripts()
    import h2c_ref  # noqa: E402

    return h2c_ref


# ----------------------------------------------------------------- CIP-179 metadata (plain CBOR)
def _head(major: int, n: int) -> bytes:
    """A definite-length CBOR head (major type `major`, argument `n`), as cip179 emits."""
    if n < 24:
        return bytes([(major << 5) | n])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([(major << 5) | extra]) + n.to_bytes(size, "big")
    raise ValueError("integer too large for CBOR")


def _encode(x) -> bytes:
    """Deterministic (definite-length) CBOR of the subset CIP-179 payloads use."""
    if isinstance(x, bool):
        raise TypeError("CIP-179 payloads have no booleans")
    if isinstance(x, int):
        return _head(0, x) if x >= 0 else _head(1, -1 - x)
    if isinstance(x, (bytes, bytearray)):
        return _head(2, len(x)) + bytes(x)
    if isinstance(x, str):
        b = x.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(x, list):
        return _head(4, len(x)) + b"".join(_encode(e) for e in x)
    if isinstance(x, dict):
        return _head(5, len(x)) + b"".join(_encode(k) + _encode(v) for k, v in x.items())
    raise TypeError(f"cannot encode {type(x)}")


def keyholder_response_metadata(survey_tx: bytes, survey_index: int, kh: bytes, option: int) -> bytes:
    """`{17: [1, [response]]}` for a Keyholder (role 4) single-choice response by `[0, kh]`.

    Matches a CIP-179 v5 response exactly (spec_version 5, survey_ref, role, credential, one
    single-choice `answer_item [1, question 0, option]`)."""
    response = {
        0: 5,                         # spec_version
        1: [survey_tx, survey_index],  # survey_ref
        2: 4,                         # role: Keyholder
        3: [0, kh],                   # credential [0, addr_keyhash]
        4: [[1, 0, option]],          # single-choice answer to question 0
    }
    return _encode({17: [1, [response]]})


# ----------------------------------------------------------------- pop_attest withdraw redeemer
def _entry_to_int_shape(e: dict) -> dict:
    """The package's attestation entry (BE32 hex fields) in the integer shape
    `plutus_data.attestation` expects."""
    i = lambda h: int(h, 16)  # noqa: E731
    h = e["h2c"]
    return {
        "survey_tx_id": e["survey_tx_id"],
        "survey_index": e["survey_index"],
        "issuer": e["issuer"],
        "voter": e["voter"],
        "today": e["today"],
        "nullifier": i(e["nullifier"]),
        "h2c": {
            "counter": h["counter"],
            "skips": [i(s) for s in h["skips"]],
            "x": i(h["x"]), "x2": i(h["x2"]), "y2": i(h["y2"]),
            "x4": i(h["x4"]), "y4": i(h["y4"]), "x8": i(h["x8"]), "y8": i(h["y8"]),
        },
        "proof_a": e["proof_a"],
        "proof_b": e["proof_b"],
        "proof_c": e["proof_c"],
    }


def _checked_entry(package: dict) -> dict:
    """The package's attestation entry in integer shape, after checking that re-encoding it gives
    the package's own redeemer byte for byte (so any later difference is deliberate)."""
    pd = _plutus_data()
    att = package.get("attestation")
    if not att:
        raise SystemExit("the package carries no attestation")
    conv = _entry_to_int_shape(att["entry"])
    if pd.cbor([pd.attestation(conv)]).hex() != att["redeemer_cbor"]:
        raise SystemExit(
            "refusing: the Plutus-data re-encoding of the package entry does not match the package's own "
            "redeemer_cbor (the on-chain encoder changed?)"
        )
    return conv


def tampered_redeemer(package: dict, delta: int):
    """`(hex, nullifier, nullifier')`: the package's redeemer with the nullifier increased by
    `delta`."""
    pd = _plutus_data()
    conv = _checked_entry(package)
    nul = conv["nullifier"]
    conv["nullifier"] = nul + delta
    return pd.cbor([pd.attestation(conv)]).hex(), nul, conv["nullifier"]


def fake_redeemer(package: dict, voter: str, nullifier: int) -> str:
    """`[entry]` with `voter` and `nullifier` replaced (hex CBOR)."""
    pd = _plutus_data()
    conv = _checked_entry(package)
    conv["voter"], conv["nullifier"] = voter, nullifier
    return pd.cbor([pd.attestation(conv)]).hex()


def two_entry_redeemer(package: dict, package2: dict) -> str:
    """`[entry 1, entry 2]` (hex CBOR)."""
    pd = _plutus_data()
    return pd.cbor([pd.attestation(_checked_entry(package)), pd.attestation(_checked_entry(package2))]).hex()


# ----------------------------------------------------------------- an always-succeeding script
class _Bits:
    """A flat bit stream, most significant bit first (Plutus Core flat encoding)."""

    def __init__(self):
        self.bits: list[int] = []

    def put(self, value: int, n: int) -> None:
        self.bits.extend((value >> i) & 1 for i in range(n - 1, -1, -1))

    def natural(self, n: int) -> None:
        """7-bit groups, least significant first, each with a continuation bit."""
        while True:
            group, n = n & 0x7F, n >> 7
            self.put((0x80 if n else 0) | group, 8)
            if not n:
                return

    def filler(self) -> None:
        while len(self.bits) % 8 != 7:
            self.bits.append(0)
        self.bits.append(1)

    def to_bytes(self) -> bytes:
        return bytes(int("".join(map(str, self.bits[i:i + 8])), 2) for i in range(0, len(self.bits), 8))


def always_succeeds(k: int) -> bytes:
    """The script (CBOR byte string of the flat program) of
    `(program 1.1.0 [(lam _ (lam ctx (con unit ()))) (con integer k)])`, `k >= 0`: applied to any
    context it returns `()`, which a Plutus V3 script must return to succeed."""
    w = _Bits()
    for v in (1, 1, 0):  # version 1.1.0
        w.natural(v)
    w.put(3, 4)  # apply
    w.put(2, 4)  # lam _
    w.put(2, 4)  # lam ctx
    w.put(4, 4); w.put(1, 1); w.put(3, 4); w.put(0, 1)  # (con unit ())  # noqa: E702
    w.put(4, 4); w.put(1, 1); w.put(0, 4); w.put(0, 1)  # (con integer …)  # noqa: E702
    w.natural(2 * k)  # zigzag
    w.filler()
    return _head(2, len(w.to_bytes())) + w.to_bytes()


def rogue_script(below: str) -> tuple[bytes, str, str, int]:
    """`(script, hash, reward address, k)`: see the module documentation."""
    pd = _plutus_data()
    target = bytes.fromhex(below)
    target_addr = pd.script_reward_address(below)
    for k in range(100_000):
        s = always_succeeds(k)
        h = hashlib.blake2b(b"\x03" + s, digest_size=28).digest()
        addr = pd.script_reward_address(h.hex())
        if h < target and addr > target_addr:
            return s, h.hex(), addr, k
    raise SystemExit("no such script found")


# ----------------------------------------------------------------- a phase-2-invalid transaction
FEE = 1_500_000  # lovelace: above the minimum fee of such a transaction (about 0.83 ADA here)
TOTAL_COLLATERAL = FEE * 3 // 2  # collateralPercentage 150
EXECUTION_UNITS = "(6000000000, 1500000)"  # steps, memory: within the per-transaction limits


def _cli(*args: str) -> str:
    cli = os.environ.get("CARDANO_CLI", "cardano-cli")
    r = subprocess.run([cli, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"cardano-cli {' '.join(args[:3])} failed: {r.stderr.strip()[:2000]}")
    return r.stdout


def _lovelace(txin: str) -> int:
    utxo = json.loads(_cli("conway", "query", "utxo", "--tx-in", txin, "--testnet-magic", os.environ.get("TESTNET_MAGIC", "42"),
                           "--output-json"))
    if txin not in utxo:
        raise SystemExit(f"{txin} is not unspent")
    return utxo[txin]["value"]["lovelace"]


def build_invalid(build_args: list[str], redeemer: str, pp: str, out: str) -> list[str]:
    """`transaction build-raw --script-invalid` from the arguments of a `transaction build` of a
    vote: the same inputs, reference inputs, withdrawal, signer, metadata and validity interval,
    the withdraw redeemer replaced, explicit execution units, a fixed fee, the change as one
    output, and a total collateral with a collateral return. Returns the arguments it ran."""
    raw: list[str] = []
    change = tx_in = collateral = None
    withdrawal_amount = 0
    it = iter(build_args)
    for a in it:
        if a == "--change-address":
            change = next(it)
        elif a == "--witness-override":
            next(it)
        elif a == "--withdrawal-reference-tx-in-redeemer-cbor-file":
            next(it)
            raw += [a, redeemer, "--withdrawal-reference-tx-in-execution-units", EXECUTION_UNITS]
        elif a == "--withdrawal-plutus-script-v3":
            raw.append(a)
        else:
            v = next(it)
            if a == "--tx-in":
                if tx_in:
                    raise SystemExit("expected one --tx-in")
                tx_in = v
            elif a == "--tx-in-collateral":
                collateral = v
            elif a == "--withdrawal":
                withdrawal_amount = int(v.rsplit("+", 1)[1])
            raw += [a, v]
    if not (change and tx_in and collateral):
        raise SystemExit("the build arguments lack --change-address, --tx-in or --tx-in-collateral")
    raw += ["--tx-out", f"{change}+{_lovelace(tx_in) + withdrawal_amount - FEE}",
            "--fee", str(FEE),
            "--tx-total-collateral", str(TOTAL_COLLATERAL),
            "--tx-out-return-collateral", f"{change}+{_lovelace(collateral) - TOTAL_COLLATERAL}",
            "--protocol-params-file", pp,
            "--script-invalid",
            "--out-file", out]
    _cli("conway", "transaction", "build-raw", *raw)
    return raw


# ----------------------------------------------------------------- issuer_registry Register
# `info` is not read on-chain (SPEC §6.1); tooling checks it as the issuer's authorization (§3.1).
# The same bytes for every key, so the transactions differ only in the key and its H(ipk).
REGISTER_INFO = b"demo: Register test entry, no authorization"
# The control key: [k] times the Jubjub generator, k derived from this tag (a key of prime order).
CONTROL_KEY_TAG = b"CIP179-POP demo/adversary/prime-order control key"
REGISTER_KEYS = {"identity": 1, "order2": 2, "prime": None}  # key -> expected order (None: ell)
SMALL_ORDER_RULE = "ipk not of small order"


def register_key(kind: str) -> tuple[tuple[int, int], int]:
    """`((x, y), order)` of the issuer key `kind`, its order checked."""
    H = _h2c_ref()
    if kind == "identity":
        p = (0, 1)
    elif kind == "order2":
        p = (0, H.Q - 1)
    elif kind == "prime":
        p = H.mul(int.from_bytes(H.b256(CONTROL_KEY_TAG), "little") % H.ELL, H.JUBJUB_GEN)
    else:
        raise SystemExit(f"unknown key {kind!r}")
    order = H.point_order(p)
    if order != (REGISTER_KEYS[kind] or H.ELL):
        raise SystemExit(f"key {kind}: order {order}, expected {REGISTER_KEYS[kind] or 'ell'}")
    return p, order


def register_datum_rules(d: dict, hint: dict, signers: set) -> list[tuple[str, bool]]:
    """The datum rules of Register (SPEC v1.2 §6.1) for the inline datum `d` (integer shape of
    plutus_data.issuer_datum) and the redeemer's `prf_hint`, in the order in which
    onchain/lib/pop/registry.ak `register_ok` checks them (it stops at the first that fails; all
    are evaluated here). `not_small_order` is the registry's formula itself, which on a curve
    point is equivalent to h2c_ref.is_small_order (checked against the 8-torsion there)."""
    H = _h2c_ref()
    x, y = d["ipk_x"], d["ipk_y"]
    try:
        prf_ok = H.verify_hint(H.ipk_input(x), hint) == (d["prf_base_x"], d["prf_base_y"])
    except (H.HintError, ValueError):
        prf_ok = False
    return [
        ("datum integers in [0, q)",
         all(0 <= v < H.Q for v in (x, y, d["prf_base_x"], d["prf_base_y"], d["revocation_root"]))),
        ("len(admin) = 28", len(bytes.fromhex(d["admin"])) == 28),
        ("admin signs", d["admin"] in signers),
        ("ipk on Jubjub", H.on_curve((x, y))),
        (SMALL_ORDER_RULE, x != 0 and y != 0 and (x * x + y * y) % H.Q != 0),
        ("prf_base = H(ipk), from the hint", prf_ok),
    ]


def detailed_json(x):
    """Plutus Data in cardano-cli's detailed JSON schema (the inverse of
    plutus_data.from_detailed_json)."""
    pd = _plutus_data()
    if isinstance(x, bool):
        raise TypeError("use Constr(0/1, []) for Bool")
    if isinstance(x, int):
        return {"int": x}
    if isinstance(x, (bytes, bytearray)):
        return {"bytes": bytes(x).hex()}
    if isinstance(x, list):
        return {"list": [detailed_json(e) for e in x]}
    if isinstance(x, pd.Map):
        return {"map": [{"k": detailed_json(k), "v": detailed_json(v)} for k, v in x.pairs]}
    if isinstance(x, pd.Constr):
        return {"constructor": x.index, "fields": [detailed_json(e) for e in x.fields]}
    raise TypeError(type(x))


def _min_lovelace(pp: str, tx_out: str, datum_json: str) -> int:
    out = _cli("conway", "transaction", "calculate-min-required-utxo", "--protocol-params-file", pp,
               "--tx-out", tx_out, "--tx-out-inline-datum-file", datum_json)
    numbers = [int(w) for w in out.replace(",", " ").split() if w.isdigit()]
    if not numbers:
        raise SystemExit(f"unexpected calculate-min-required-utxo output {out!r}")
    return numbers[-1]


def register_entry(kind: str, seed: str, wallet: dict, deployment: dict, pp: str, out_dir: str) -> dict:
    """Writes `datum.json`, `redeemer.json` (detailed schema, for cardano-cli), the same Data as
    CBOR (`datum.cbor`, `redeemer.cbor`), `build-args.txt` (one argument per line, without
    `--testnet-magic` and `--out-file`, like `pop`'s) and `key.json` (the key, H(ipk), the hint
    counter, the asset name and the rule evaluation) to `out_dir`; returns `key.json`'s content."""
    H, pd = _h2c_ref(), _plutus_data()
    (x, y), order = register_key(kind)
    hint = H.make_hint(H.ipk_input(x))
    prf = H.verify_hint(H.ipk_input(x), hint)  # raises unless the hint verifies (counter <= 32)
    seed_tx, seed_ix = seed.split("#")
    seed_ix = int(seed_ix)
    asset = H.registry_asset_name(bytes.fromhex(seed_tx), seed_ix).hex()
    admin = wallet["payment_key_hash"]
    datum = {"ipk_x": x, "ipk_y": y, "prf_base_x": prf[0], "prf_base_y": prf[1], "revocation_root": 0,
             "admin": admin, "info": REGISTER_INFO.hex()}
    rules = register_datum_rules(datum, hint, {admin})
    failing = [name for name, holds in rules if not holds]
    if failing != ([] if kind == "prime" else [SMALL_ORDER_RULE]):
        raise SystemExit(f"refusing: key {kind} fails the Register rules {failing}, expected "
                         f"{'none' if kind == 'prime' else [SMALL_ORDER_RULE]}")
    datum_pd = pd.issuer_datum(datum)
    redeemer_pd = pd.register_redeemer({"transaction_id": seed_tx, "output_index": seed_ix}, hint)
    os.makedirs(out_dir, exist_ok=True)
    files = {}
    for name, value in (("datum", datum_pd), ("redeemer", redeemer_pd)):
        j = detailed_json(value)
        if pd.cbor(pd.from_detailed_json(j)) != pd.cbor(value):
            raise SystemExit(f"refusing: the {name} JSON does not read back as the same Plutus Data")
        files[name] = os.path.join(out_dir, f"{name}.json")
        with open(files[name], "w") as f:
            json.dump(j, f)
            f.write("\n")
        with open(os.path.join(out_dir, f"{name}.cbor"), "wb") as f:
            f.write(pd.cbor(value))
    policy = deployment["registry_policy"]
    if deployment["issuer_registry"]["hash"] != policy:
        raise SystemExit("the deployment's registry hash is not its registry policy id")
    address = deployment["issuer_registry"]["address"]
    token = f"1 {policy}.{asset}"
    lovelace = _min_lovelace(pp, f"{address}+0+{token}", files["datum"])
    args = ["--tx-in", seed, "--tx-in-collateral", seed,
            "--tx-out", f"{address}+{lovelace}+{token}", "--tx-out-inline-datum-file", files["datum"],
            "--mint", token, "--mint-tx-in-reference", deployment["chain"]["issuer_registry_ref"],
            "--mint-plutus-script-v3", "--mint-reference-tx-in-redeemer-file", files["redeemer"],
            "--policy-id", policy, "--required-signer-hash", admin, "--change-address", wallet["address"]]
    with open(os.path.join(out_dir, "build-args.txt"), "w") as f:
        f.write("\n".join(args) + "\n")
    info = {"key": kind, "ipk": [x, y], "order": "ell" if order == H.ELL else order,
            "h_ipk": list(prf), "prf_hint_counter": hint["counter"], "seed": seed, "asset_name": asset,
            "registry_policy": policy, "admin": admin, "lovelace": lovelace,
            "rules": [{"rule": name, "holds": holds} for name, holds in rules]}
    with open(os.path.join(out_dir, "key.json"), "w") as f:
        json.dump(info, f, indent=1)
        f.write("\n")
    return info


# ----------------------------------------------------------------------------------------- CLI
def _emit(data_hex: str, out: str | None) -> None:
    if out:
        with open(out, "wb") as f:
            f.write(bytes.fromhex(data_hex))
    else:
        print(data_hex)


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("plain-response", help="label-17 CBOR of a bare Keyholder response (no attestation)")
    a.add_argument("--survey", required=True, help="TXID or TXID#INDEX")
    a.add_argument("--kh", required=True, help="28-byte payment key hash (hex)")
    a.add_argument("--option", type=int, default=0, help="single-choice option index for question 0")
    a.add_argument("--out")

    a = sub.add_parser("tamper-redeemer", help="a withdraw redeemer with the nullifier bumped")
    a.add_argument("--package", required=True, help="a vote package JSON with an attestation")
    a.add_argument("--bump", choices=["q", "one"], default="q", help="add q (fails the range check) or 1 (fails Groth16)")
    a.add_argument("--out")

    a = sub.add_parser("fake-redeemer", help="an attestation-shaped redeemer with another voter and nullifier")
    a.add_argument("--package", required=True)
    a.add_argument("--voter", required=True, help="28-byte key hash (hex)")
    a.add_argument("--nullifier", type=int, required=True)
    a.add_argument("--out")

    a = sub.add_parser("two-entry-redeemer", help="[entry of --package, entry of --package2]")
    a.add_argument("--package", required=True)
    a.add_argument("--package2", required=True)
    a.add_argument("--out")

    a = sub.add_parser("build-invalid", help="a vote transaction rebuilt with build-raw --script-invalid")
    a.add_argument("--build-args", required=True, help="build-args.txt of a pop relay build")
    a.add_argument("--redeemer", required=True, help="the withdraw redeemer CBOR to use instead")
    a.add_argument("--pp", required=True, help="protocol parameters JSON (cardano-cli query protocol-parameters)")
    a.add_argument("--out", required=True)

    a = sub.add_parser("rogue-script", help="an always-succeeding V3 script ordered against a given script hash")
    a.add_argument("--below", required=True, help="the other script's hash (hex, 28 bytes)")
    a.add_argument("--out", required=True, help="cardano-cli text envelope to write")

    a = sub.add_parser("register-entry", help="files and build arguments of an issuer_registry Register for a given key")
    a.add_argument("--key", required=True, choices=list(REGISTER_KEYS),
                   help="identity (0, 1) or order2 (0, q-1): small order; prime: the control")
    a.add_argument("--seed", required=True, help="TXID#INDEX: a pure-ADA UTxO of the wallet, spent (and the collateral)")
    a.add_argument("--wallet", required=True, help="the admin's pop wallet.json (address, payment_key_hash)")
    a.add_argument("--deployment", required=True, help="deploy/deployment.json (registry policy, address, reference script)")
    a.add_argument("--pp", required=True, help="protocol parameters JSON (for the minimum ADA of the registry output)")
    a.add_argument("--out-dir", required=True)
    args = p.parse_args(argv)

    if args.cmd == "plain-response":
        tx_hex = args.survey.split("#", 1)[0].strip()
        index = int(args.survey.split("#", 1)[1]) if "#" in args.survey else 0
        tx = bytes.fromhex(tx_hex)
        kh = bytes.fromhex(args.kh)
        if len(tx) != 32:
            raise SystemExit(f"survey tx id must be 32 bytes, got {len(tx)}")
        if len(kh) != 28:
            raise SystemExit(f"kh must be 28 bytes, got {len(kh)}")
        _emit(keyholder_response_metadata(tx, index, kh, args.option).hex(), args.out)
    elif args.cmd == "tamper-redeemer":
        package = json.load(open(args.package))
        delta = Q if args.bump == "q" else 1
        red_hex, nul, nul2 = tampered_redeemer(package, delta)
        print(f"# nullifier {nul} -> {nul2} (+{args.bump})", file=sys.stderr)
        _emit(red_hex, args.out)
    elif args.cmd == "fake-redeemer":
        if len(bytes.fromhex(args.voter)) != 28:
            raise SystemExit("--voter must be 28 bytes")
        _emit(fake_redeemer(json.load(open(args.package)), args.voter, args.nullifier), args.out)
    elif args.cmd == "two-entry-redeemer":
        _emit(two_entry_redeemer(json.load(open(args.package)), json.load(open(args.package2))), args.out)
    elif args.cmd == "build-invalid":
        build_args = [line for line in open(args.build_args).read().split("\n") if line]
        ran = build_invalid(build_args, args.redeemer, args.pp, args.out)
        print("$ cardano-cli conway transaction build-raw " + " ".join(ran), file=sys.stderr)
        print(f"tx_body: {args.out}")
    elif args.cmd == "rogue-script":
        script, h, addr, k = rogue_script(args.below)
        env = {"type": "PlutusScriptV3",
               "description": f"(program 1.1.0 [(lam _ (lam ctx (con unit ()))) (con integer {k})]): always succeeds",
               "cborHex": (_head(2, len(script)) + script).hex()}
        with open(args.out, "w") as f:
            json.dump(env, f, indent=1)
            f.write("\n")
        print(f"script_hash: {h}")
        print(f"reward_address: {addr}")
        print(f"k: {k}")
    elif args.cmd == "register-entry":
        info = register_entry(args.key, args.seed, json.load(open(args.wallet)), json.load(open(args.deployment)),
                              args.pp, args.out_dir)
        print(f"key: {info['key']} (order {info['order']})")
        print(f"ipk_x: {info['ipk'][0]}")
        print(f"ipk_y: {info['ipk'][1]}")
        print(f"h_ipk: ({info['h_ipk'][0]}, {info['h_ipk'][1]}) (prf_hint counter {info['prf_hint_counter']})")
        print(f"asset_name: {info['asset_name']} (from the seed {info['seed']})")
        for r in info["rules"]:
            print(f"rule: {'holds ' if r['holds'] else 'FAILS '} {r['rule']}")
        print(f"build_args: {os.path.join(args.out_dir, 'build-args.txt')}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
