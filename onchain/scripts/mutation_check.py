#!/usr/bin/env python3
"""Mutation check of the test suite: each mutant deletes or weakens one on-chain check, and the
suite must then fail (the mutant is "killed").

    python3 scripts/mutation_check.py [MUTANT_ID ...]     (run from anywhere; ~1 s of CPU per mutant)

For each mutant, the project (including build/packages, so nothing is fetched) is copied to a
temporary directory, one exact text replacement is applied to one source file (it must occur
exactly once), and `aiken check` runs there. The temporary copies are deleted. Exit status 0 iff
every mutant has its expected outcome.

Why this exists: an Aiken `fail` test passes when its body halts AND when it returns `False`, so
a negative test written as `fail { f(x) == <value f never returns> }` passes whatever `f` does.
Such tests once guarded none of the hash-to-curve checks; this script makes that kind of gap
visible. One mutant is EXPECTED to survive: a magic-value backdoor (`skip_ok` accepting the skip
value 424242) cannot be caught by example-based tests that never use that value.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
AIKEN = os.environ.get("AIKEN", os.path.expanduser("~/.aiken/bin/aiken"))

H2C_ALL_CHECKS = ("  expect shape_ok(hint)\n  let body = prefix(input)\n  expect skips_ok(body, hint.skips, 0)\n"
                  "  let dig = digest(body, hint.counter)\n  let y = y_of(dig)\n"
                  "  expect root_ok(y, greatest_of(dig), hint.x)\n  expect cleared_ok(hint.x, y, hint)\n")
PREPARE_ALL_CHECKS = ("  expect well_formed(att)\n  expect list.has(tx.extra_signatories, att.voter)\n"
                      "  expect within_day(tx.validity_range, att.today)\n"
                      "  let issuer = find_issuer(tx.reference_inputs, registry_policy, att.issuer)\n"
                      "  expect datum_in_field(issuer)\n"
                      "  let h_ctx = h2c.verify(ctx_bytes(att.survey_tx_id, att.survey_index), att.h2c)\n")

# (id, description, file, old text, new text, expected outcome)
MUTANTS = [
    ("H0", "h2c.verify checks nothing", "lib/pop/h2c.ak", H2C_ALL_CHECKS, "  trace input\n", "killed"),
    ("M1", "h2c.verify: no skip proofs", "lib/pop/h2c.ak", "  expect skips_ok(body, hint.skips, 0)\n", "", "killed"),
    ("M2", "h2c.verify: no shape check", "lib/pop/h2c.ak", "  expect shape_ok(hint)\n", "", "killed"),
    ("M2b", "shape_ok: no len(skips) = counter", "lib/pop/h2c.ak",
     "    list.length(hint.skips) == hint.counter,\n", "", "killed"),
    ("M2c", "shape_ok: len(skips) <= counter", "lib/pop/h2c.ak",
     "    list.length(hint.skips) == hint.counter,\n", "    list.length(hint.skips) <= hint.counter,\n", "killed"),
    ("M8", "root_ok: no greatest pin (the -H attack)", "lib/pop/h2c.ak", "    x > q_half == greatest,\n", "",
     "killed"),
    ("M19", "skip_ok: backdoor accepting s = 424242", "lib/pop/h2c.ak", "    yy == 1,\n",
     "    yy == 1,\n    s == 424242,\n", "survives"),
    ("M26", "cleared_ok: no identity check", "lib/pop/h2c.ak", "    hint.x8 != 0 || hint.y8 != 1,\n", "", "killed"),
    ("M27", "doubled: no range check of the outputs", "lib/pop/h2c.ak",
     "    0 <= x2,\n    x2 < q,\n    0 <= y2,\n    y2 < q,\n", "", "killed"),
    ("P0", "attest.prepare checks nothing", "lib/pop/attest.ak", PREPARE_ALL_CHECKS,
     "  let issuer = find_issuer(tx.reference_inputs, registry_policy, att.issuer)\n"
     "  let h_ctx = (att.h2c.x8, att.h2c.y8)\n", "killed"),
    ("M3", "prepare: no datum range check", "lib/pop/attest.ak", "  expect datum_in_field(issuer)\n", "", "killed"),
    ("M9", "prepare: no signer check", "lib/pop/attest.ak", "  expect list.has(tx.extra_signatories, att.voter)\n",
     "", "killed"),
    ("M10", "prepare: no field lengths and ranges", "lib/pop/attest.ak", "  expect well_formed(att)\n", "", "killed"),
    ("M11", "prepare: no validity-interval check", "lib/pop/attest.ak",
     "  expect within_day(tx.validity_range, att.today)\n", "", "killed"),
    ("M24", "within_day: inclusive upper bound treated as exclusive", "lib/pop/attest.ak",
     "              upper < end\n", "              upper <= end\n", "killed"),
    ("M20", "verify_each: only the first entry is checked", "lib/pop/attest.ak", "    [att, ..rest] -> and {\n",
     "    [att, ..rest] -> or {\n        rest == rest && False,\n", "killed"),
    ("M21", "verify_all: more than 9 IC points accepted", "lib/pop/attest.ak",
     "  expect [ic0, ic1, ic2, ic3, ic4, ic5, ic6, ic7, ic8] = vk.ic\n",
     "  expect [ic0, ic1, ic2, ic3, ic4, ic5, ic6, ic7, ic8, ..] = vk.ic\n", "killed"),
    ("M22", "vk_x_8: inputs 5 and 6 swapped", "lib/pop/groth16.ak",
     "  let s5 = term(s4, x5, ic6)\n  let s6 = term(s5, x6, ic7)\n",
     "  let s5 = term(s4, x6, ic6)\n  let s6 = term(s5, x5, ic7)\n", "killed"),
    ("M28", "withdraw: empty redeemer accepted", "validators/pop_attest.ak", "    expect [_, ..] = redeemer\n", "",
     "killed"),
    ("M25", "in_field: x <= q", "lib/pop/registry.ak", "  0 <= x && x < q\n", "  0 <= x && x <= q\n", "killed"),
    ("M16", "registry: NFT need not be alone in its output", "lib/pop/registry.ak",
     "  expect only_nft(out.value, policy_id, name)\n", "", "killed"),
    ("M17", "registry: reference script allowed on the registry output", "lib/pop/registry.ak",
     "  expect out.reference_script == None\n", "", "killed"),
    ("M29", "register: seed need not be spent", "lib/pop/registry.ak",
     "  expect list.any(tx.inputs, fn(input) { input.output_reference == seed })\n", "", "killed"),
    # SPEC v1.1 §6.1: ipk on the curve, prf_base = H(ipk) verified from the Register hint
    ("M30", "register: ipk need not be on the curve", "lib/pop/registry.ak",
     "    on_curve(datum.ipk_x, datum.ipk_y),\n", "", "killed"),
    ("M31", "register: prf_base need not be H(ipk)", "lib/pop/registry.ak",
     "    prf_base_ok(datum, prf_hint),\n", "", "killed"),
    ("M32", "prf_base_ok: only the y-coordinate compared (-H(ipk) has the same y)", "lib/pop/registry.ak",
     "  h2c.verify(ipk_input(d.ipk_x), prf_hint) == (d.prf_base_x, d.prf_base_y)\n",
     "  h2c.verify(ipk_input(d.ipk_x), prf_hint).2nd == d.prf_base_y\n", "killed"),
    ("M33", "prf_base_ok: the hint verified but its output ignored", "lib/pop/registry.ak",
     "  h2c.verify(ipk_input(d.ipk_x), prf_hint) == (d.prf_base_x, d.prf_base_y)\n",
     "  h2c.verify(ipk_input(d.ipk_x), prf_hint) == h2c.verify(ipk_input(d.ipk_x), prf_hint)\n", "killed"),
    ("M34", "ipk_input: BE32 instead of LE32", "lib/pop/registry.ak",
     "builtin.integer_to_bytearray(False, 32, ipk_x)", "builtin.integer_to_bytearray(True, 32, ipk_x)", "killed"),
    ("M35", "on_curve: a = +1 instead of -1", "lib/pop/registry.ak",
     "  ( yy - xx - 1 - jubjub_d * xx % q * yy ) % q == 0\n",
     "  ( yy + xx - 1 - jubjub_d * xx % q * yy ) % q == 0\n", "killed"),
    # SPEC v1.2 §6.1: ipk not of small order (x != 0, y != 0, x^2 + y^2 != 0 mod q)
    ("M36", "register: ipk may be of small order", "lib/pop/registry.ak",
     "    not_small_order(datum.ipk_x, datum.ipk_y),\n", "", "killed"),
    ("M37", "not_small_order: x = 0 allowed (the identity and (0, -1))", "lib/pop/registry.ak",
     "    x != 0,\n", "", "killed"),
    ("M38", "not_small_order: y = 0 allowed (the points of order 4)", "lib/pop/registry.ak",
     "    y != 0,\n", "", "killed"),
    ("M39", "not_small_order: x^2 + y^2 = 0 allowed (the points of order 8)", "lib/pop/registry.ak",
     "    ( x * x + y * y ) % q != 0,\n", "", "killed"),
    ("M40", "not_small_order: x^2 - y^2 instead of x^2 + y^2", "lib/pop/registry.ak",
     "    ( x * x + y * y ) % q != 0,\n", "    ( x * x - y * y ) % q != 0,\n", "killed"),
]


def run_mutant(work, mid, desc, rel, old, new):
    copy = os.path.join(work, mid)
    shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns("applied", "__pycache__", "plutus.json"))
    try:
        path = os.path.join(copy, rel)
        text = open(path).read()
        n = text.count(old)
        if n != 1:
            return "not-applied", [f"pattern found {n} times"]
        open(path, "w").write(text.replace(old, new, 1))
        r = subprocess.run([AIKEN, "check"], cwd=copy, capture_output=True, text=True)
        start = r.stdout.find("{")
        if start < 0:
            return "no-compile", [(r.stderr.strip().splitlines() or [""])[-1]]
        report = json.JSONDecoder().raw_decode(r.stdout[start:])[0]
        failed = [f"{m['name']}.{t['title']}" for m in report["modules"] for t in m["tests"] if t["status"] != "pass"]
        return ("killed" if failed else "survives"), failed
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def main(argv):
    selected = set(argv[1:])
    bad = 0
    with tempfile.TemporaryDirectory(prefix="mutation_check_") as work:
        for mid, desc, rel, old, new, expected in MUTANTS:
            if selected and mid not in selected:
                continue
            outcome, tests = run_mutant(work, mid, desc, rel, old, new)
            ok = outcome == expected
            bad += 0 if ok else 1
            print(f"{'OK ' if ok else 'BAD'} {mid:4s} {desc}: {outcome} (expected {expected})"
                  + (f", by {len(tests)} test(s)" if outcome == "killed" else ""), flush=True)
            for t in tests:
                print(f"        {t}")
    print("all mutants as expected" if not bad else f"{bad} mutant(s) NOT as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
