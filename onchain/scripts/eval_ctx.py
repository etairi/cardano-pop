#!/usr/bin/env python3
"""Evaluates the COMPILED validators (plutus.json, parameters applied with `aiken blueprint apply`)
against complete PlutusV3 ScriptContexts with `aiken uplc eval`, and prints the execution units.

    ~/.aiken/bin/aiken build && python3 scripts/eval_ctx.py [--json out.json] [--artifacts DIR]

DIR is the repository's artifacts/ directory (default: ../artifacts next to onchain/).

Unlike `aiken check`, nothing here can be constant-folded: the script receives the whole context
as one Data argument, exactly as the ledger passes it, so the costs are those of a real
transaction with the same shape. Two verifying keys are used, and every scenario says which:

  * "real": pop-core's REAL verifying key (artifacts/keys/vk.json) and its real attestation and
    Register vectors (artifacts/vectors/{redeemer,issuer_datum,register_redeemer}.json, which must
    match the copy lib/pop/vectors_generated.ak used by the Aiken tests; checked here).
    pop_attest is applied exactly as for a deployment: to this project's issuer_registry hash and
    the real key, and the registry UTxO sits at the registry script;
  * "sim": the TEST-ONLY simulated key and proofs of vectors/sim_attest.json (known trapdoor), for
    what a real key cannot show: the double-vote attacks with proofs that do verify for the
    attacker's inputs, and attestations whose H(ctx) needs 0, 1 or 3 skipped counters (cost per
    skipped counter).
Registry scenarios use the issuer_registry hash as policy id and no Groth16 key.

Context encoding: plutus-ledger-api V3 (ScriptContext = Constr 0 [TxInfo, Redeemer, ScriptInfo],
TxInfo with 16 fields). Each scenario says whether it must succeed; the script exits non-zero if
any outcome differs.
"""
import json
import os
import re
import subprocess
import sys
import tempfile

import h2c_ref
import plutus_data as pd
from plutus_data import Constr, Map, NOTHING, TRUE, FALSE, just

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ARTIFACTS = (sys.argv[sys.argv.index("--artifacts") + 1] if "--artifacts" in sys.argv
             else os.path.join(os.path.dirname(ROOT), "artifacts"))
AIKEN = os.environ.get("AIKEN", os.path.expanduser("~/.aiken/bin/aiken"))
DAY = 86_400_000


# ------------------------------------------------------------------------------- V3 encodings
def key_cred(h: bytes):
    return Constr(0, [h])


def script_cred(h: bytes):
    return Constr(1, [h])


def address(payment, stake=None):
    return Constr(0, [payment, NOTHING if stake is None else just(Constr(0, [stake]))])


def value(lovelace: int, tokens=()):
    """Ledger value map; `tokens` = [(policy, name, qty)] (one policy each, sorted by caller)."""
    entries = [(b"", Map([(b"", lovelace)]))] if lovelace is not None else []
    by_policy = {}
    for pol, name, qty in tokens:
        by_policy.setdefault(pol, []).append((name, qty))
    for pol in sorted(by_policy):
        entries.append((pol, Map(sorted(by_policy[pol]))))
    return Map(entries)


def out_ref(txid: bytes, idx: int):
    return Constr(0, [txid, idx])


NO_DATUM = Constr(0, [])


def inline(d):
    return Constr(2, [d])


def tx_out(addr, val, datum=NO_DATUM):
    return Constr(0, [addr, val, datum, NOTHING])


def tx_in(ref, out):
    return Constr(0, [ref, out])


def interval(lower: int, upper: int, upper_inclusive=False):
    return Constr(0, [Constr(0, [Constr(1, [lower]), TRUE]),
                      Constr(0, [Constr(1, [upper]), TRUE if upper_inclusive else FALSE])])


ALWAYS = Constr(0, [Constr(0, [Constr(0, []), TRUE]), Constr(0, [Constr(2, []), TRUE])])


def tx_info(inputs=(), ref_inputs=(), outputs=(), fee=400_000, mint=None, certs=(), withdrawals=(),
            valid=ALWAYS, signers=(), redeemers=(), txid=b"\xcd" * 32):
    return Constr(0, [list(inputs), list(ref_inputs), list(outputs), fee,
                      mint if mint is not None else Map([]), list(certs), Map(list(withdrawals)), valid,
                      list(signers), Map(list(redeemers)), Map([]), txid, Map([]), [], NOTHING, NOTHING])


def context(info, redeemer, script_info):
    return Constr(0, [info, redeemer, script_info])


# purposes (redeemer keys) and script infos
def p_minting(policy):
    return Constr(0, [policy])


def p_spending(ref):
    return Constr(1, [ref])


def p_rewarding(cred):
    return Constr(2, [cred])


def p_certifying(i, cert):
    return Constr(3, [i, cert])


def i_spending(ref, datum):
    return Constr(1, [ref, NOTHING if datum is None else just(datum)])


# ------------------------------------------------------------------------------- aiken helpers
def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"command failed: {' '.join(cmd)}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def validator(blueprint: dict, title: str) -> dict:
    return next(v for v in blueprint["validators"] if v["title"] == title)


def evaluate(code_file: str, ctx) -> dict:
    """Runs `aiken uplc eval`; success prints JSON {result, cpu, mem} on stdout, a failure prints
    an error report with the consumed budget (`cpu: N` / `memory: M`) on stderr and exits 1."""
    arg = f"(con data ({pd.text(ctx)}))"
    r = subprocess.run([AIKEN, "uplc", "eval", "-c", code_file, arg], capture_output=True, text=True)
    if r.returncode == 0:
        out = r.stdout.strip()
        res, _ = json.JSONDecoder().raw_decode(out[out.find("{"):])
        return {"ok": res.get("result") == "(con unit ())", "cpu": res.get("cpu"), "mem": res.get("mem"),
                "result": str(res.get("result"))[:120]}
    cpu = re.search(r"cpu:\s*(\d+)", r.stderr)
    mem = re.search(r"memory:\s*(\d+)", r.stderr)
    return {"ok": False, "cpu": int(cpu.group(1)) if cpu else None, "mem": int(mem.group(1)) if mem else None,
            "result": "error: " + " ".join(r.stderr.split())[:100]}


# ------------------------------------------------------------------------------- real vectors
def ak_bytes_const(source: str, name: str) -> str:
    """Hex of `pub const <name>: ByteArray = #"..."` in an Aiken source file."""
    m = re.search(r"pub const " + re.escape(name) + r': ByteArray =\s*#"([0-9a-f]*)"', source)
    if not m:
        raise SystemExit(f"lib/pop/vectors_generated.ak: no ByteArray constant {name}")
    return m.group(1)


def real_vectors() -> dict:
    """pop-core's real vectors as Plutus Data, after checking that they are the ones of the copy
    lib/pop/vectors_generated.ak that the Aiken end-to-end tests use (same CBOR)."""
    def detailed(name):
        return pd.from_detailed_json(json.load(open(os.path.join(ARTIFACTS, "vectors", name))))

    vk = pd.load_checked_vk(os.path.join(ARTIFACTS, "keys", "vk.json"))
    out = {"vk": vk, "redeemer": detailed("redeemer.json"), "datum": detailed("issuer_datum.json"),
           "register": detailed("register_redeemer.json")}
    ak = open(os.path.join(ROOT, "lib", "pop", "vectors_generated.ak")).read()
    for key, const in [("redeemer", "redeemer_cbor"), ("datum", "issuer_datum_cbor"),
                       ("register", "registry_register_mint_cbor")]:
        if pd.cbor(out[key]).hex() != ak_bytes_const(ak, const):
            raise SystemExit(f"artifacts/vectors differ from lib/pop/vectors_generated.ak ({const}); "
                             "re-copy the generated file (README)")
    if pd.cbor(pd.verifying_key(vk)).hex() != ak_bytes_const(ak, "vk_cbor"):
        raise SystemExit("artifacts/keys/vk.json differs from lib/pop/vectors_generated.ak (vk_cbor)")
    out["vk_cbor"] = ak_bytes_const(ak, "vk_cbor")
    out["copycat_datum_cbor"] = ak_bytes_const(ak, "registry_register_neg_minus_h_datum_cbor")
    out["circuit_id"] = pd.circuit_id(vk)
    return out


# ------------------------------------------------------------------------------- scenarios
def main():
    with tempfile.TemporaryDirectory(prefix="eval_ctx_") as work:
        return run_all(work)


def run_all(work: str) -> int:
    out_json = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    bp = json.load(open(os.path.join(ROOT, "plutus.json")))
    sim = json.load(open(os.path.join(ROOT, "vectors", "sim_attest.json")))
    real = real_vectors()

    reg = validator(bp, "issuer_registry.issuer_registry.mint")
    assert reg["hash"] == pd.script_hash_v3(reg["compiledCode"]), "script hash mismatch"
    reg_file = os.path.join(work, "issuer_registry.hex")
    open(reg_file, "w").write(reg["compiledCode"])
    reg_hash = bytes.fromhex(reg["hash"])

    # ---- apply pop_attest parameters (registry_policy, then vk), as in README
    def apply_pop_attest(tag: str, registry_policy: bytes, vk_cbor: str):
        a1 = os.path.join(work, f"applied1_{tag}.json")
        a2 = os.path.join(work, f"applied2_{tag}.json")
        run([AIKEN, "blueprint", "apply", "-i", os.path.join(ROOT, "plutus.json"), "-m", "pop_attest", "-v",
             "pop_attest", "-o", a1, pd.cbor(registry_policy).hex()])
        run([AIKEN, "blueprint", "apply", "-i", a1, "-m", "pop_attest", "-v", "pop_attest", "-o", a2, vk_cbor])
        v = validator(json.load(open(a2)), "pop_attest.pop_attest.withdraw")
        assert v["hash"] == pd.script_hash_v3(v["compiledCode"]), "script hash mismatch"
        code_file = os.path.join(work, f"pop_attest_{tag}.hex")
        open(code_file, "w").write(v["compiledCode"])
        return v, code_file

    # the TEST-ONLY key, applied to the scenario's tag-derived registry policy
    pa, pa_file = apply_pop_attest("sim", bytes.fromhex(sim["registry_policy"]), sim["vk_cbor"])
    # the real key, applied to this project's registry hash: the deployment configuration
    pr, pr_file = apply_pop_attest("real", reg_hash, real["vk_cbor"])
    pa_unapplied = validator(bp, "pop_attest.pop_attest.withdraw")
    fee_in = tx_in(out_ref(b"\xee" * 32, 0), tx_out(address(key_cred(b"\x11" * 28)), value(20_000_000)))
    change = tx_out(address(key_cred(b"\x11" * 28)), value(19_500_000))
    reg_addr = address(script_cred(reg_hash))
    scen = []  # (key, title, code file, context, expected success)

    def withdraw_ctx(own, registry, entries, signers, valid, amount=0):
        """A vote transaction: one fee input, `registry` as reference input, one change output, the
        withdrawal from `own` with redeemer `entries` (a list of Attestation Data)."""
        info = tx_info(inputs=[fee_in], ref_inputs=[registry], outputs=[change], withdrawals=[(own, amount)],
                       valid=valid, signers=sorted(set(signers)), redeemers=[(p_rewarding(own), entries)])
        return context(info, entries, Constr(2, [own]))

    def with_field(c: Constr, i: int, v) -> Constr:
        return Constr(c.index, c.fields[:i] + [v] + c.fields[i + 1:])

    # ================================================================ pop_attest, REAL key
    own_r = script_cred(bytes.fromhex(pr["hash"]))
    real_att = real["redeemer"][0]  # Constr 0 [tx_id, index, issuer, voter, today, nullifier, h2c, a, b, c]
    r_issuer, r_voter, r_today, r_nullifier = real_att.fields[2:6]
    r_counter = real_att.fields[6].fields[0]
    real_registry = tx_in(out_ref(b"\x5e" * 32, 0),
                          tx_out(reg_addr, value(2_000_000, [(reg_hash, r_issuer, 1)]), inline(real["datum"])))
    r_day = interval(r_today * DAY, (r_today + 1) * DAY)  # the vector's interval: the whole day

    def real_ctx(entries, signers=(r_voter,), valid=r_day):
        return withdraw_ctx(own_r, real_registry, entries, signers, valid)

    ak = open(os.path.join(ROOT, "lib", "pop", "vectors_generated.ak")).read()
    other_voter = bytes.fromhex(ak_bytes_const(ak, "neg_wrong_voter_voter"))
    swapped = Constr(0, real_att.fields[:7] + [real_att.fields[9], real_att.fields[8], real_att.fields[7]])
    k = "real"
    for n in (1, 2, 3, 4):
        what = "1 attestation" if n == 1 else f"{n} attestations (the same one repeated)"
        scen.append((k, f"pop_attest withdraw, {what}, H(ctx) counter {r_counter}", pr_file,
                     real_ctx([real_att] * n), True))
    # Not a validator rule: `aiken uplc eval` stops at its default budget (see COSTS.md §1).
    scen.append((k, "pop_attest withdraw, 5 attestations (over the CPU budget; must fail)", pr_file,
                 real_ctx([real_att] * 5), False))
    scen += [
        (k, "pop_attest withdraw, today + 1, tx valid on that day (must fail: pairing)", pr_file,
         real_ctx([with_field(real_att, 4, r_today + 1)], valid=interval((r_today + 1) * DAY, (r_today + 2) * DAY)),
         False),
        (k, "pop_attest withdraw, another voter, who signs (must fail: pairing)", pr_file,
         real_ctx([with_field(real_att, 3, other_voter)], signers=(other_voter,)), False),
        (k, "pop_attest withdraw, nullifier + q (must fail: range check)", pr_file,
         real_ctx([with_field(real_att, 5, r_nullifier + h2c_ref.Q)]), False),
        (k, "pop_attest withdraw, proof A and C swapped (must fail: pairing)", pr_file, real_ctx([swapped]), False),
        (k, "pop_attest withdraw, 4th of 4 entries with A and C swapped (must fail)", pr_file,
         real_ctx([real_att] * 3 + [swapped]), False),
        (k, "pop_attest withdraw, voter not signing (must fail)", pr_file, real_ctx([real_att], signers=()), False),
    ]

    # ================================================================ pop_attest, TEST-ONLY simulated key
    own = script_cred(bytes.fromhex(pa["hash"]))
    policy = bytes.fromhex(sim["registry_policy"])
    issuer = bytes.fromhex(sim["attestations"][0]["issuer"])
    datum = pd.issuer_datum(sim["issuer_datum"])
    registry_ref = tx_in(out_ref(b"\xaa" * 32, 0),
                         tx_out(address(script_cred(b"\xbb" * 28)), value(2_000_000, [(policy, issuer, 1)]), inline(datum)))
    today = sim["attestations"][0]["today"]
    day_window = interval(today * DAY + 3_600_000, today * DAY + 7_200_000)

    def attest_ctx(atts, signers=None, valid=day_window, amount=0, registry=registry_ref):
        signers = [bytes.fromhex(a["voter"]) for a in atts] if signers is None else signers
        return withdraw_ctx(own, registry, [pd.attestation(a) for a in atts], signers, valid, amount)

    A = sim["attestations"]  # H(ctx) counters 0, 1, 3, 2
    bad = dict(A[0], nullifier=A[0]["nullifier"] + 1)
    datum_plus_q = pd.issuer_datum(sim["issuer_datum"] | {"prf_base_x": sim["issuer_datum"]["prf_base_x"] + h2c_ref.Q})
    registry_plus_q = tx_in(out_ref(b"\xaa" * 32, 0),
                            tx_out(address(script_cred(b"\xbb" * 28)), value(2_000_000, [(policy, issuer, 1)]),
                                   inline(datum_plus_q)))
    k = "sim"
    scen += [
        (k, "pop_attest withdraw, 1 attestation, H(ctx) counter 0", pa_file, attest_ctx([A[0]]), True),
        (k, "pop_attest withdraw, 1 attestation, H(ctx) counter 1", pa_file, attest_ctx([A[1]]), True),
        (k, "pop_attest withdraw, 1 attestation, H(ctx) counter 2", pa_file, attest_ctx([A[3]]), True),
        (k, "pop_attest withdraw, 1 attestation, H(ctx) counter 3", pa_file, attest_ctx([A[2]]), True),
        (k, "pop_attest withdraw, 2 attestations (counters 0, 1)", pa_file, attest_ctx(A[:2]), True),
        (k, "pop_attest withdraw, 3 attestations (counters 0, 1, 3)", pa_file, attest_ctx(A[:3]), True),
        (k, "pop_attest withdraw, 4 attestations (counters 0, 1, 3, 2)", pa_file, attest_ctx(A[:4]), True),
        (k, "pop_attest withdraw, 5 attestations (over the CPU budget; must fail)", pa_file,
         attest_ctx(A[:4] + [A[0]]), False),
        (k, "pop_attest withdraw, non-zero amount (2 ADA)", pa_file, attest_ctx([A[0]], amount=2_000_000), True),
        (k, "pop_attest withdraw, attack -H(ctx), nullifier q - n (must fail)", pa_file,
         attest_ctx([sim["attack_minus_h"]]), False),
        (k, "pop_attest withdraw, attack: skip a valid h2c counter (must fail)", pa_file,
         attest_ctx([sim["attack_skip_valid_counter"]]), False),
        (k, "pop_attest withdraw, registry datum prf_base_x + q (must fail)", pa_file,
         attest_ctx([A[0]], registry=registry_plus_q), False),
        (k, "pop_attest withdraw, wrong nullifier (must fail)", pa_file, attest_ctx([bad]), False),
        (k, "pop_attest withdraw, nullifier + q (must fail)", pa_file,
         attest_ctx([dict(A[0], nullifier=A[0]["nullifier"] + h2c_ref.Q)]), False),
        (k, "pop_attest withdraw, voter not signing (must fail)", pa_file, attest_ctx([A[0]], signers=[]), False),
        (k, "pop_attest withdraw, validity past the day (must fail)", pa_file,
         attest_ctx([A[0]], valid=interval(today * DAY, (today + 1) * DAY + 1)), False),
        (k, "pop_attest withdraw, no TTL (must fail)", pa_file,
         attest_ctx([A[0]], valid=Constr(0, [Constr(0, [Constr(1, [today * DAY]), TRUE]), Constr(0, [Constr(2, []), TRUE])])), False),
    ]

    # ---- pop_attest publish (no Groth16 work; the sim-key script)
    def cert_ctx(cert):
        info = tx_info(inputs=[fee_in], outputs=[change], certs=[cert], redeemers=[(p_certifying(0, cert), Constr(0, []))])
        return context(info, Constr(0, []), Constr(3, [0, cert]))

    scen += [
        (k, "pop_attest publish RegStaking (deposit Nothing)", pa_file, cert_ctx(Constr(0, [own, NOTHING])), True),
        (k, "pop_attest publish RegStaking (deposit Just 2 ADA)", pa_file, cert_ctx(Constr(0, [own, just(2_000_000)])), True),
        (k, "pop_attest publish UnRegStaking (must fail)", pa_file, cert_ctx(Constr(1, [own, just(2_000_000)])), False),
        (k, "pop_attest publish DelegStaking to abstain (must fail)", pa_file,
         cert_ctx(Constr(2, [own, Constr(1, [Constr(1, [])])])), False),
    ]
    # spend at the pop_attest address: no spend handler
    ref_x = out_ref(b"\x01" * 32, 0)
    junk_x = tx_in(ref_x, tx_out(address(own), value(5_000_000)))
    scen.append((k, "pop_attest spend (must fail)", pa_file,
                 context(tx_info(inputs=[junk_x], redeemers=[(p_spending(ref_x), Constr(0, []))]), Constr(0, []),
                         i_spending(ref_x, None)), False))

    # ================================================================ issuer_registry (no Groth16 key)
    def register_ctx(redeemer, datum_, nft_, seed_ref, admin_, ref_script=None, signers=None):
        """A Register transaction: spends the seed, mints the NFT into a registry output with
        inline `datum_`, signed by `admin_` (or `signers`)."""
        seed_in = tx_in(seed_ref, tx_out(address(key_cred(admin_)), value(20_000_000)))
        out = Constr(0, [reg_addr, value(2_000_000, [(reg_hash, nft_, 1)]), inline(datum_),
                         NOTHING if ref_script is None else just(ref_script)])
        info = tx_info(inputs=[seed_in], outputs=[out, change], mint=Map([(reg_hash, Map([(nft_, 1)]))]),
                       signers=[admin_] if signers is None else signers,
                       redeemers=[(p_minting(reg_hash), redeemer)])
        return context(info, redeemer, Constr(0, [reg_hash]))

    k = "-"
    # pop-core's Register vector (its sample issuer; H(ipk) hint counter 2) and its copycat
    r_reg = real["register"]  # Constr 0 [OutputReference, H2CHint]
    r_seed = r_reg.fields[0]
    r_nft = h2c_ref.registry_asset_name(*r_seed.fields)
    r_admin = real["datum"].fields[5]
    r_hint_counter = r_reg.fields[1].fields[0]
    d = real["datum"].fields
    copycat = Constr(0, d[:2] + [(h2c_ref.Q - d[2]) % h2c_ref.Q, d[3]] + d[4:6] + [b"copycat"])
    assert pd.cbor(copycat).hex() == real["copycat_datum_cbor"], "copycat datum differs from pop-core's"
    scen += [
        (k, f"issuer_registry mint Register, pop-core vector (H(ipk) counter {r_hint_counter})", reg_file,
         register_ctx(r_reg, real["datum"], r_nft, r_seed, r_admin), True),
        (k, "issuer_registry mint Register, pop-core copycat prf_base = -H(ipk) (must fail)", reg_file,
         register_ctx(r_reg, copycat, r_nft, r_seed, r_admin), False),
    ]

    # the simulated scenario's issuer (zkbk ShowVRC key; its H(ipk) hint has counter 0)
    rr = sim["registry_register"]
    seed = (bytes.fromhex(sim["registry_seed"]["transaction_id"]), sim["registry_seed"]["output_index"])
    seed_ref = out_ref(*seed)
    nft = h2c_ref.registry_asset_name(*seed)
    admin = bytes.fromhex(sim["issuer_datum"]["admin"])
    register = pd.register_redeemer(sim["registry_seed"], rr["prf_hint"])
    assert pd.cbor(register).hex() == rr["redeemer_cbor"]

    def neg_case(name, group="negatives"):
        """The fixture issuer's Register transaction with the ipk, prf_base and hint of case `name`
        of vectors/sim_attest.json `registry_register.<group>` (negatives, small_order, accepted)."""
        c = rr[group][name]
        d_ = sim["issuer_datum"] | {"ipk_x": c["ipk"][0], "ipk_y": c["ipk"][1], "prf_base_x": c["prf_base"][0],
                                    "prf_base_y": c["prf_base"][1]}
        return register_ctx(pd.register_redeemer(sim["registry_seed"], c["prf_hint"]), pd.issuer_datum(d_), nft,
                            seed_ref, admin)

    # SPEC v1.2 §6.1: an ipk of small order is rejected (each case with its true H(ipk) and hint, so
    # the small-order check alone rejects it); keys outside the prime-order subgroup that are not of
    # small order are accepted
    so, acc = rr["small_order"], rr["accepted"]
    assert so["identity"]["ipk"] == [0, 1] and acc["twin"]["ipk"][0] == sim["issuer_datum"]["ipk_x"]
    scen += [
        (k, f"issuer_registry mint Register, fixture issuer (H(ipk) counter {rr['prf_hint']['counter']})", reg_file,
         register_ctx(register, datum, nft, seed_ref, admin), True),
        (k, "issuer_registry mint Register, no admin signature (must fail)", reg_file,
         register_ctx(register, datum, nft, seed_ref, admin, signers=[]), False),
        (k, "issuer_registry mint Register, reference script on the output (must fail)", reg_file,
         register_ctx(register, datum, nft, seed_ref, admin, ref_script=b"\x5c" * 28), False),
        (k, "issuer_registry mint Register, prf_base = -H(ipk), honest hint (must fail)", reg_file,
         neg_case("minus_h"), False),
        (k, "issuer_registry mint Register, prf_base = [2]H(ipk) (must fail)", reg_file, neg_case("double_h"), False),
        (k, "issuer_registry mint Register, hint skipping a valid counter (must fail)", reg_file,
         neg_case("skip_valid_counter"), False),
        (k, "issuer_registry mint Register, ipk off the curve (must fail)", reg_file, neg_case("off_curve_ipk"), False),
        (k, "issuer_registry mint Register, ipk = (0, 1), the identity (must fail: small order)", reg_file,
         neg_case("identity", "small_order"), False),
        (k, "issuer_registry mint Register, ipk = (0, -1), order 2 (must fail: small order)", reg_file,
         neg_case("order2", "small_order"), False),
        (k, "issuer_registry mint Register, ipk of order 4 (must fail: small order)", reg_file,
         neg_case("order4_i", "small_order"), False),
        (k, "issuer_registry mint Register, ipk of order 8 (must fail: small order)", reg_file,
         neg_case("order8_pp", "small_order"), False),
        (k, f"issuer_registry mint Register, another prime-order ipk (H(ipk) counter {acc['prime_order']['prf_hint']['counter']})",
         reg_file, neg_case("prime_order", "accepted"), True),
        (k, f"issuer_registry mint Register, twin (x, -y) of the fixture ipk, order 2l (counter {acc['twin']['prf_hint']['counter']})",
         reg_file, neg_case("twin", "accepted"), True),
        (k, f"issuer_registry mint Register, mixed order ipk + T4, order 4l (counter {acc['mixed_order4']['prf_hint']['counter']})",
         reg_file, neg_case("mixed_order4", "accepted"), True),
        (k, f"issuer_registry mint Register, mixed order ipk + T8, order 8l (counter {acc['mixed_order8']['prf_hint']['counter']})",
         reg_file, neg_case("mixed_order8", "accepted"), True),
    ]

    reg_out = tx_out(reg_addr, value(2_000_000, [(reg_hash, nft, 1)]), inline(datum))
    reg_ref = out_ref(b"\xaa" * 32, 0)
    reg_utxo = tx_in(reg_ref, reg_out)
    new_d = sim["issuer_datum"] | {"revocation_root": 7, "info": b"v2".hex()}
    upd_out = tx_out(reg_addr, value(2_000_000, [(reg_hash, nft, 1)]), inline(pd.issuer_datum(new_d)))
    update = pd.UPDATE
    info = tx_info(inputs=[reg_utxo, fee_in], outputs=[upd_out, change], signers=[admin],
                   redeemers=[(p_spending(reg_ref), update)])
    scen.append((k, "issuer_registry spend Update", reg_file, context(info, update, i_spending(reg_ref, datum)), True))
    bad_d = sim["issuer_datum"] | {"ipk_x": 1}
    info_bad = tx_info(inputs=[reg_utxo, fee_in], outputs=[tx_out(reg_addr, value(2_000_000, [(reg_hash, nft, 1)]),
                                                                  inline(pd.issuer_datum(bad_d))), change],
                       signers=[admin], redeemers=[(p_spending(reg_ref), update)])
    scen.append((k, "issuer_registry spend Update changing ipk (must fail)", reg_file,
                 context(info_bad, update, i_spending(reg_ref, datum)), False))

    # Update merging two registry entries (same immutable fields) into one output with both NFTs
    nft2 = h2c_ref.registry_asset_name(b"\x0f" * 32, 7)
    reg_ref2 = out_ref(b"\xab" * 32, 1)
    reg_utxo2 = tx_in(reg_ref2, tx_out(reg_addr, value(2_000_000, [(reg_hash, nft2, 1)]), inline(datum)))
    merged = tx_out(reg_addr, value(4_000_000, [(reg_hash, nft, 1), (reg_hash, nft2, 1)]), inline(pd.issuer_datum(new_d)))
    info_merge = tx_info(inputs=[reg_utxo, reg_utxo2, fee_in], outputs=[merged, change], signers=[admin],
                         redeemers=[(p_spending(reg_ref), update), (p_spending(reg_ref2), update)])
    scen.append((k, "issuer_registry spend Update merging two NFTs in one output (must fail)", reg_file,
                 context(info_merge, update, i_spending(reg_ref, datum)), False))

    close, retire = pd.CLOSE, pd.RETIRE
    burn = Map([(reg_hash, Map([(nft, -1)]))])
    info = tx_info(inputs=[reg_utxo, fee_in], outputs=[change], mint=burn, signers=[admin],
                   redeemers=[(p_minting(reg_hash), retire), (p_spending(reg_ref), close)])
    scen.append((k, "issuer_registry spend Close", reg_file, context(info, close, i_spending(reg_ref, datum)), True))
    scen.append((k, "issuer_registry mint Retire (same tx)", reg_file, context(info, retire, Constr(0, [reg_hash])), True))

    junk_ref = out_ref(b"\x99" * 32, 4)
    junk = tx_in(junk_ref, tx_out(reg_addr, value(3_000_000)))
    info = tx_info(inputs=[junk, fee_in], outputs=[change], redeemers=[(p_spending(junk_ref), update)])
    scen.append((k, "issuer_registry spend junk (no NFT, no signature)", reg_file,
                 context(info, update, i_spending(junk_ref, None)), True))

    # ---- run
    results, failures = [], 0
    for key, title, code, ctx, expect_ok in scen:
        r = evaluate(code, ctx)
        good = r["ok"] == expect_ok
        failures += 0 if good else 1
        results.append({"key": key, "scenario": title, "expected_success": expect_ok, **r, "as_expected": good})
        print(f"{'OK ' if good else 'BAD'} [{key:4s}] {title:76s} cpu={r.get('cpu')!s:>14} mem={r.get('mem')!s:>9}"
              f"  {r['result'] if not r['ok'] else ''}"[:220])
    sizes = {"pop_attest (unapplied)": len(pa_unapplied["compiledCode"]) // 2,
             "pop_attest (applied, real key)": len(pr["compiledCode"]) // 2,
             "pop_attest (applied, sim key)": len(pa["compiledCode"]) // 2,
             "issuer_registry": len(reg["compiledCode"]) // 2}
    hashes = {"issuer_registry": reg["hash"], "pop_attest (unapplied)": pa_unapplied["hash"],
              "pop_attest (applied: issuer_registry hash, real key)": pr["hash"],
              "pop_attest (applied: sim registry policy, sim key)": pa["hash"]}
    print("script sizes (bytes of compiledCode):", sizes)
    for name, h in hashes.items():
        print(f"hash {name}: {h}")
    print("real key circuit_id:", real["circuit_id"])
    if out_json:
        json.dump({"aiken": run([AIKEN, "--version"]).strip(), "results": results, "sizes": sizes,
                   "hashes": hashes, "real_key_circuit_id": real["circuit_id"],
                   "keys": {"real": "pop-core verifying key artifacts/keys/vk.json and its real attestation proof",
                            "sim": "TEST-ONLY simulated key of vectors/sim_attest.json (known trapdoor)",
                            "-": "no Groth16 key involved"}},
                  open(out_json, "w"), indent=1)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
