#!/usr/bin/env python3
"""Measures alternative implementations of `attest.verify_all` (COSTS.md §5) on complete
ScriptContexts.

    ~/.aiken/bin/aiken build && python3 scripts/measure_variants.py [--json out.json]

For each variant, the project (including build/packages, so nothing is fetched) is copied to a
temporary directory, the function `pub fn verify_all` in lib/pop/attest.ak is replaced by the
variant's source, the copy is built with `aiken build`, and scripts/eval_ctx.py runs there. The
pop_attest withdraw rows for 1 to 5 attestations are reported for both keys of eval_ctx.py: the
REAL key (pop-core's attestation repeated n times, H(ctx) counter 2) and the TEST-ONLY simulated
key (attestations with H(ctx) counters 0, 1, 3, 2, then the first again). Temporary copies are
deleted.

Variants:
  * shipped      the code in this repository: the key is decompressed once and passed to a
                 recursive per-entry loop as separate parameters;
  * per_entry    the code before this change: the generic `groth16.verify` per entry, which
                 decompresses alpha, beta, gamma, delta, ic_0..ic_8 and computes e(alpha, beta)
                 for every attestation;
  * let_closure  the key decompressed with `let` and captured by a `list.all` closure;
  * g1_list      the IC points decompressed into a `List<G1Element>` and folded per entry.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
AIKEN = os.environ.get("AIKEN", os.path.expanduser("~/.aiken/bin/aiken"))

HEADER = """pub fn verify_all(
  registry_policy: PolicyId,
  vk: VerifyingKey,
  atts: List<Attestation>,
  tx: Transaction,
) -> Bool {
"""

VARIANTS = {
    "shipped": None,
    "per_entry": HEADER + """  list.all(
    atts,
    fn(att) {
      groth16.verify(
        vk,
        prepare(registry_policy, att, tx),
        att.proof_a,
        att.proof_b,
        att.proof_c,
      )
    },
  )
}
""",
    "let_closure": HEADER + """  expect [ic0, ic1, ic2, ic3, ic4, ic5, ic6, ic7, ic8] = vk.ic
  let ab = groth16.alpha_beta(vk)
  let gamma = builtin.bls12_381_g2_uncompress(vk.gamma)
  let delta = builtin.bls12_381_g2_uncompress(vk.delta)
  let p0 = builtin.bls12_381_g1_uncompress(ic0)
  let p1 = builtin.bls12_381_g1_uncompress(ic1)
  let p2 = builtin.bls12_381_g1_uncompress(ic2)
  let p3 = builtin.bls12_381_g1_uncompress(ic3)
  let p4 = builtin.bls12_381_g1_uncompress(ic4)
  let p5 = builtin.bls12_381_g1_uncompress(ic5)
  let p6 = builtin.bls12_381_g1_uncompress(ic6)
  let p7 = builtin.bls12_381_g1_uncompress(ic7)
  let p8 = builtin.bls12_381_g1_uncompress(ic8)
  list.all(
    atts,
    fn(att) {
      groth16.pairing_ok(
        ab,
        gamma,
        delta,
        groth16.vk_x_8(p0, p1, p2, p3, p4, p5, p6, p7, p8, prepare(registry_policy, att, tx)),
        att.proof_a,
        att.proof_b,
        att.proof_c,
      )
    },
  )
}
""",
    "g1_list": HEADER + """  expect [ic0, ..ics] = list.map(vk.ic, builtin.bls12_381_g1_uncompress)
  expect 8 == list.length(ics)
  let ab = groth16.alpha_beta(vk)
  let gamma = builtin.bls12_381_g2_uncompress(vk.gamma)
  let delta = builtin.bls12_381_g2_uncompress(vk.delta)
  list.all(
    atts,
    fn(att) {
      groth16.pairing_ok(
        ab,
        gamma,
        delta,
        fold_points(ic0, ics, prepare(registry_policy, att, tx)),
        att.proof_a,
        att.proof_b,
        att.proof_c,
      )
    },
  )
}

fn fold_points(acc: G1Element, ics: List<G1Element>, xs: List<Int>) -> G1Element {
  when ics is {
    [] -> acc
    [ic, ..rest] -> {
      expect [x, ..rest_xs] = xs
      fold_points(builtin.bls12_381_g1_add(acc, builtin.bls12_381_g1_scalar_mul(x, ic)), rest, rest_xs)
    }
  }
}
""",
}

def run(cmd, cwd):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise SystemExit(f"{' '.join(cmd)} failed in {cwd}:\n{r.stdout}\n{r.stderr}")
    return r


def measure(name, source, work):
    copy = os.path.join(work, name)
    shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns("applied", "__pycache__"))
    if source is not None:
        path = os.path.join(copy, "lib", "pop", "attest.ak")
        text = open(path).read()
        m = re.search(r"pub fn verify_all\(.*?\n}\n", text, re.S)
        assert m, "verify_all not found"
        open(path, "w").write(text[:m.start()] + source + text[m.end():])
    build = subprocess.run([AIKEN, "build"], cwd=copy, capture_output=True, text=True)
    if build.returncode != 0:
        raise SystemExit(f"variant {name} does not build:\n{build.stderr[-2000:]}")
    out = os.path.join(copy, "eval.json")
    run([sys.executable, "-B", os.path.join(copy, "scripts", "eval_ctx.py"), "--json", out,
         "--artifacts", os.path.join(os.path.dirname(ROOT), "artifacts")], copy)
    res = json.load(open(out))
    shutil.rmtree(copy)
    out_rows = {}
    for key, one in [("real", "pop_attest withdraw, 1 attestation, H(ctx) counter 2"),
                     ("sim", "pop_attest withdraw, 1 attestation, H(ctx) counter 0")]:
        rows = {}
        for r in res["results"]:
            if r["key"] != key:
                continue
            if r["scenario"] == one:
                rows[1] = r
            m = re.match(r"pop_attest withdraw, (\d) attestations", r["scenario"])
            if m:
                rows[int(m.group(1))] = r
        assert sorted(rows) == [1, 2, 3, 4, 5], (key, sorted(rows))
        out_rows[key] = {k: {"cpu": v["cpu"], "mem": v["mem"], "ok": v["ok"], "result": v["result"]}
                         for k, v in sorted(rows.items())}
    return {"hashes": res["hashes"], "sizes": res["sizes"], "rows": out_rows}


def main():
    out_json = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    results = {}
    with tempfile.TemporaryDirectory(prefix="verify_all_variants_") as work:
        for name, source in VARIANTS.items():
            results[name] = measure(name, source, work)
    for key, what in [("real", "REAL key: pop-core's attestation repeated n times (H(ctx) counter 2)"),
                      ("sim", "TEST-ONLY simulated key: H(ctx) counters 0, 1, 3, 2, then the first again")]:
        print(what)
        print(f"{'variant':12s} " + " ".join(f"{k} att{'s' if k > 1 else ''}".rjust(24) for k in range(1, 6)))
        for name, r in results.items():
            cells = []
            for k in range(1, 6):
                row = r["rows"][key][k]
                cells.append((f"{row['cpu']:,}" + ("" if row["ok"] else " (fail)")).rjust(24))
            print(f"{name:12s} " + " ".join(cells))
    if out_json:
        version = subprocess.run([AIKEN, "--version"], capture_output=True, text=True).stdout.strip()
        json.dump({"aiken": version, "variants": results,
                   "note": "rows 'real': pop-core's real attestation (H(ctx) counter 2) repeated n times under the "
                           "real verifying key; rows 'sim': H(ctx) counters 0, 1, 3, 2 (sim_attest.json "
                           "attestations 0-3), row 5 repeats attestation 0; '(fail)' at about 1e10 CPU = over "
                           "the default budget of `aiken uplc eval` (10e9 CPU, 16.5e6 memory)"},
                  open(out_json, "w"), indent=1)


if __name__ == "__main__":
    main()
