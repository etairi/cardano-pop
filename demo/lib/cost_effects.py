#!/usr/bin/env python3
"""What makes the `pop_attest` cost of an attested vote differ between demo runs.

    cost_effects.py table     # one row per demo/output/run-*/, and the formula's residuals
    cost_effects.py measure   # the two either-or effects, measured with `aiken uplc eval` (~1 s)

`table` reads each run's transcript.log and costs.tsv: the survey, the registry policy (SPEC v1.1 or
v1.2), the `H(ctx)` counter, the number of skipped counters whose check divides a 4-word number
(below) and the root-sign bit `greatest` (recomputed with onchain/scripts/h2c_ref.py), which of the
vote's two reference inputs the ledger passes first (it orders them by transaction id: the issuer's
registry UTxO or the UTxO holding `pop_attest` as a reference script), and the fee, size and
execution units of the attested votes. It then compares each row with

    CPU    = 3,048,335,609 + 9,555,221 * counter - 6,069 * small + 156,049 * [bit = 0]
             + 4,081,509 * [script first]
    memory =       394,349 +    19,770 * counter                 +     501 * [bit = 0]
             +    14,012 * [script first]

`small` counts the skipped counters c whose skip check (onchain/lib/pop/h2c.ak `skip_ok`) ends in
`non_residue * (yy - 1) % q` with a dividend 7 * ((y_c^2 mod q) - 1) below 2^256, i.e. of 4 64-bit
words instead of 5 (about 31 % of skips). `modInteger` is priced by operand size: with the 4-word
divisor q, the mainnet PlutusV3 model gives 161,159 CPU for a 4-word and 167,228 for a 5-word
dividend (c00 + c10*x + c01*y + c20*x^2 + c11*x*y + c02*y^2 = 123,203 + 1,716x + 7,305y + 57x^2 +
960xy - 900y^2), a difference of 6,069 CPU; its memory cost depends on the divisor only. The
constant terms and the three either-or terms are what `measure` prints; the per-counter terms
(a skip with a 5-word dividend) come from the devnet runs `032810Z` (counter 1) and `045204Z`
(counter 0) at equal bit and order.

`measure` evaluates the COMPILED `pop_attest` (the published blueprint onchain/plutus.json, its
parameters applied with `aiken blueprint apply` as in onchain/README.md) on full V3 script
contexts built with onchain/scripts/eval_ctx.py, which differ only in the property measured:
  * reference-input order: pop-core's real attestation (artifacts/vectors, the real verifying key)
    with reference inputs [registry], [registry, script UTxO] and [script UTxO, registry];
  * sign bit: the TEST-ONLY simulated key of onchain/vectors/sim_attest.json (scripts/g16sim.py,
    known trapdoor, never deployable), with proofs that verify for six synthetic counter-0 surveys,
    three per bit (survey ids BLAKE2b-256("cost-effects/survey" || BE4(i)), the first ones found);
  * the size of a skip's dividend: the same simulated key, six synthetic counter-1 surveys with
    sign bit 1, three whose skip check divides a 4-word and three a 5-word number (the first ones
    found in the same sequence of survey ids).
Every evaluation must succeed. Nothing is written outside a temporary directory; Python writes no
bytecode (onchain/scripts is imported read-only).
"""
import hashlib
import json
import os
import re
import sys
import tempfile

sys.dont_write_bytecode = True
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "onchain", "scripts"))
import h2c_ref as H  # noqa: E402

REGISTRY = {"f5106ba82c81276365c9cb0cf3b51340257f3e8c3a83582b4346a911": "v1.2",
            "816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07": "v1.1"}
BASE_CPU, BASE_MEM = 3_048_335_609, 394_349        # counter 0, bit 1, registry first
PER_COUNTER = (9_555_221, 19_770)                  # a skip whose check divides a 5-word number
SMALL_SKIP = (-6_069, 0)                           # ... a 4-word number instead
BIT0 = (156_049, 501)
SCRIPT_FIRST = (4_081_509, 14_012)


def sign_bit(hint: dict) -> int:
    return int(hint["x"] > (H.Q - 1) // 2)


def words(n: int) -> int:
    """Size of a Plutus integer in 64-bit words (at least 1), as the cost model counts it."""
    return max(1, (abs(n).bit_length() + 63) // 64)


def skip_dividend_words(inp: bytes, counter: int) -> list:
    """For each skipped counter c < counter: the size of the dividend 7 * ((y_c^2 mod q) - 1) of
    the last `% q` in h2c.ak `skip_ok`."""
    out = []
    for c in range(counter):
        y = int.from_bytes(H.digest_b256(inp, c)[:63], "little") % H.Q
        out.append(words(H.G * (y * y % H.Q - 1)))
    return out


def table() -> int:
    out = os.path.join(REPO, "demo", "output")
    print("| run (survey) | SPEC | H(ctx) counter | 4-word skips | sign bit | first reference input | fee | size | CPU | memory |")
    rows = []
    for d in sorted(os.listdir(out)):
        log_file = os.path.join(out, d, "transcript.log")
        if not d.startswith("run-") or not os.path.exists(log_file):
            continue
        log = open(log_file).read()
        survey = re.search(r"ok   survey ([0-9a-f]{64})#(\d+)", log)
        reg = re.search(r"registry_utxo: ([0-9a-f]{64})", log)
        ref = re.search(r"pop_attest_ref: ([0-9a-f]{64})", log)
        pol = re.search(r"registry_policy: ([0-9a-f]{56})", log)
        if not (survey and reg and ref and pol):
            print(f"{d}: incomplete run, skipped")
            continue
        ctx = H.ctx_bytes(bytes.fromhex(survey.group(1)), int(survey.group(2)))
        hint = H.make_hint(ctx)
        small = skip_dividend_words(ctx, hint["counter"]).count(4)
        first = "registry" if reg.group(1) < ref.group(1) else "script"
        votes = set()
        for line in open(os.path.join(out, d, "costs.tsv")).read().splitlines()[1:]:
            f = line.split("\t")
            if "withdrawing reward" in line:
                mem, cpu = re.search(r'"memory":(\d+),"steps":(\d+)', f[4]).groups()
                votes.add((int(f[2]), int(f[3]), int(cpu), int(mem)))
        for fee, size, cpu, mem in sorted(votes):
            rows.append((d, hint["counter"], small, sign_bit(hint), first, cpu, mem))
            print(f"| `{d}` (`{survey.group(1)[:8]}…`) | {REGISTRY.get(pol.group(1), '?')} | {hint['counter']} | "
                  f"{small} | {sign_bit(hint)} | {first} | {fee:,} | {size:,} | {cpu:,} | {mem:,} |")
    print()
    nonzero = 0
    for d, counter, small, bit, first, cpu, mem in rows:
        pc = (BASE_CPU + PER_COUNTER[0] * counter + SMALL_SKIP[0] * small + BIT0[0] * (bit == 0)
              + SCRIPT_FIRST[0] * (first == "script"))
        pm = (BASE_MEM + PER_COUNTER[1] * counter + SMALL_SKIP[1] * small + BIT0[1] * (bit == 0)
              + SCRIPT_FIRST[1] * (first == "script"))
        nonzero += (cpu, mem) != (pc, pm)
        print(f"{d}: formula {pc:,} / {pm:,}; residual CPU {cpu - pc:+,}, memory {mem - pm:+,}")
    print(f"{len(rows)} rows, {nonzero} with a non-zero residual")
    return 0


def measure() -> int:
    import eval_ctx as E  # noqa: E402  (imported here: it needs aiken only for `measure`)
    import g16sim  # noqa: E402
    from plutus_data import Constr, just  # noqa: E402

    bp_path = os.path.join(E.ROOT, "plutus.json")
    bp = json.load(open(bp_path))
    reg_hash = bytes.fromhex(E.validator(bp, "issuer_registry.issuer_registry.mint")["hash"])
    fee_in = E.tx_in(E.out_ref(b"\xee" * 32, 0), E.tx_out(E.address(E.key_cred(b"\x11" * 28)), E.value(20_000_000)))
    change = E.tx_out(E.address(E.key_cred(b"\x11" * 28)), E.value(19_500_000))
    failures = 0

    with tempfile.TemporaryDirectory(prefix="cost_effects_") as work:
        def applied(tag: str, policy: bytes, vk_cbor: str):
            a1, a2 = os.path.join(work, f"{tag}1.json"), os.path.join(work, f"{tag}2.json")
            E.run([E.AIKEN, "blueprint", "apply", "-i", bp_path, "-m", "pop_attest", "-v", "pop_attest", "-o", a1,
                   E.pd.cbor(policy).hex()])
            E.run([E.AIKEN, "blueprint", "apply", "-i", a1, "-m", "pop_attest", "-v", "pop_attest", "-o", a2, vk_cbor])
            v = E.validator(json.load(open(a2)), "pop_attest.pop_attest.withdraw")
            code = os.path.join(work, f"{tag}.hex")
            open(code, "w").write(v["compiledCode"])
            return v["hash"], code

        def run(code, own, registry_inputs, entry, voter, today):
            info = E.tx_info(inputs=[fee_in], ref_inputs=registry_inputs, outputs=[change], withdrawals=[(own, 0)],
                             valid=E.interval(today * E.DAY, (today + 1) * E.DAY), signers=[voter],
                             redeemers=[(E.p_rewarding(own), [entry])])
            return E.evaluate(code, E.context(info, [entry], Constr(2, [own])))

        # ---- 1. reference-input order, real key and real attestation
        real = E.real_vectors()
        h, code = applied("real", reg_hash, real["vk_cbor"])
        print(f"pop_attest applied to (R = {reg_hash.hex()}, real VK) = {h}")
        own = E.script_cred(bytes.fromhex(h))
        att = real["redeemer"][0]
        issuer, voter, today = att.fields[2], att.fields[3], att.fields[4]
        registry = E.tx_in(E.out_ref(b"\x5e" * 32, 0),
                           E.tx_out(E.address(E.script_cred(reg_hash)), E.value(2_000_000, [(reg_hash, issuer, 1)]),
                                    E.inline(real["datum"])))
        script_utxo = E.tx_in(E.out_ref(b"\x24" * 32, 0),
                              Constr(0, [E.address(E.script_cred(b"\xaf" * 28)), E.value(22_136_160), E.NO_DATUM,
                                         just(bytes.fromhex(h))]))
        res = {}
        for name, refs in (("[registry]", [registry]), ("[registry, script UTxO]", [registry, script_utxo]),
                           ("[script UTxO, registry]", [script_utxo, registry])):
            r = run(code, own, refs, att, voter, today)
            res[name] = r
            failures += not r["ok"]
            print(f"  real attestation, reference inputs {name:24s} ok={r['ok']} CPU {r['cpu']:,} memory {r['mem']:,}")
        a, b, c = res.values()
        print(f"  => a second reference input after the registry: {b['cpu'] - a['cpu']:+,} CPU, {b['mem'] - a['mem']:+,} memory;"
              f" the script UTxO first: {c['cpu'] - b['cpu']:+,} CPU, {c['mem'] - b['mem']:+,} memory")

        # ---- 2. root-sign bit of H(ctx), TEST-ONLY simulated key, verifying proofs
        sim = json.load(open(os.path.join(E.ROOT, "vectors", "sim_attest.json")))
        setup = g16sim.SimSetup(8, b"pop_attest")
        if setup.vk_hex() != {k: sim["vk"][k] for k in ("alpha", "beta", "gamma", "delta", "ic")}:
            raise SystemExit("g16sim no longer reproduces vectors/sim_attest.json's key")
        policy = bytes.fromhex(sim["registry_policy"])
        h, code = applied("sim", policy, sim["vk_cbor"])
        own = E.script_cred(bytes.fromhex(h))
        d = sim["issuer_datum"]
        issuer, today = sim["attestations"][0]["issuer"], sim["attestations"][0]["today"]
        registry = E.tx_in(E.out_ref(b"\x5e" * 32, 0),
                           E.tx_out(E.address(E.script_cred(b"\xbb" * 28)),
                                    E.value(2_000_000, [(policy, bytes.fromhex(issuer), 1)]), E.inline(E.pd.issuer_datum(d))))
        voter = hashlib.blake2b(b"cost-effects/voter", digest_size=28).digest()
        k = int.from_bytes(hashlib.blake2b(b"cost-effects/prf-key", digest_size=32).digest(), "little") % H.ELL
        found, i = {0: [], 1: []}, 0
        while min(len(v) for v in found.values()) < 3:
            tx = hashlib.blake2b(b"cost-effects/survey" + i.to_bytes(4, "big"), digest_size=32).digest()
            i += 1
            hint = H.make_hint(H.ctx_bytes(tx, 0))
            if hint["counter"] == 0 and len(found[sign_bit(hint)]) < 3:
                found[sign_bit(hint)].append((tx, hint))
        costs = {}
        for bit in (0, 1):
            for tx, hint in found[bit]:
                h_ctx = (hint["x8"], hint["y8"])
                nullifier = H.mul(k, h_ctx)[0]
                inputs = [d["ipk_x"], H.statement(tx, 0, voter), nullifier, d["prf_base_x"], d["prf_base_y"],
                          h_ctx[0], h_ctx[1], today]
                proof = setup.prove(inputs)
                entry = E.pd.attestation({"survey_tx_id": tx.hex(), "survey_index": 0, "issuer": issuer,
                                          "voter": voter.hex(), "today": today, "nullifier": nullifier, "h2c": hint,
                                          "proof_a": proof["a"], "proof_b": proof["b"], "proof_c": proof["c"]})
                r = run(code, own, [registry], entry, voter, today)
                failures += not r["ok"]
                costs.setdefault(bit, set()).add((r["cpu"], r["mem"]))
                print(f"  sim key, survey {tx.hex()[:16]}…, counter 0, sign bit {bit}: ok={r['ok']} "
                      f"CPU {r['cpu']:,} memory {r['mem']:,}")
        if all(len(v) == 1 for v in costs.values()):
            (c0, m0), (c1, m1) = next(iter(costs[0])), next(iter(costs[1]))
            print(f"  => sign bit 0 instead of 1: {c0 - c1:+,} CPU, {m0 - m1:+,} memory")
        else:
            print(f"  => costs differ within a group: {costs}")
            failures += 1

        # ---- 3. size of the skip check's dividend, same simulated key, counter 1, sign bit 1
        found, i = {4: [], 5: []}, 0
        while min(len(v) for v in found.values()) < 3:
            tx = hashlib.blake2b(b"cost-effects/survey" + i.to_bytes(4, "big"), digest_size=32).digest()
            i += 1
            ctx = H.ctx_bytes(tx, 0)
            hint = H.make_hint(ctx)
            if hint["counter"] == 1 and sign_bit(hint) == 1:
                w = skip_dividend_words(ctx, 1)[0]
                if len(found[w]) < 3:
                    found[w].append((tx, hint))
        costs = {}
        for w in (4, 5):
            for tx, hint in found[w]:
                h_ctx = (hint["x8"], hint["y8"])
                nullifier = H.mul(k, h_ctx)[0]
                inputs = [d["ipk_x"], H.statement(tx, 0, voter), nullifier, d["prf_base_x"], d["prf_base_y"],
                          h_ctx[0], h_ctx[1], today]
                proof = setup.prove(inputs)
                entry = E.pd.attestation({"survey_tx_id": tx.hex(), "survey_index": 0, "issuer": issuer,
                                          "voter": voter.hex(), "today": today, "nullifier": nullifier, "h2c": hint,
                                          "proof_a": proof["a"], "proof_b": proof["b"], "proof_c": proof["c"]})
                r = run(code, own, [registry], entry, voter, today)
                failures += not r["ok"]
                costs.setdefault(w, set()).add((r["cpu"], r["mem"]))
                print(f"  sim key, survey {tx.hex()[:16]}…, counter 1, sign bit 1, skip dividend {w} words: "
                      f"ok={r['ok']} CPU {r['cpu']:,} memory {r['mem']:,}")
        if all(len(v) == 1 for v in costs.values()):
            (c4, m4), (c5, m5) = next(iter(costs[4])), next(iter(costs[5]))
            print(f"  => a skip dividend of 4 words instead of 5: {c4 - c5:+,} CPU, {m4 - m5:+,} memory")
        else:
            print(f"  => costs differ within a group: {costs}")
            failures += 1
    print("OK" if not failures else f"FAILED ({failures})")
    return 1 if failures else 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "table":
        sys.exit(table())
    if cmd == "measure":
        sys.exit(measure())
    print(__doc__)
    sys.exit(2)
