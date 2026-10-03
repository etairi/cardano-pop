#!/usr/bin/env python3
"""Replays the demo's refused small-order Register transactions offline, to show which rule
refused them. run-demo.sh runs it on its own run directory right after the adversary step
(step `small_order.replay`); it also takes recorded runs. A few seconds; needs Aiken v1.1.24, no
devnet.

    small_order_replay.py demo/output/run-<UTC> [...]

For a refused `cardano-cli conway transaction build`, cardano-cli 11.0 prints the failing script
("Script base64 encoded bytes") and its argument, the complete PlutusV3 ScriptContext of the
transaction ("Script base64 encoded arguments"). For each of `small-order/{identity,order2}/build.err`
of each run directory this script

  1. checks that the printed script is the deployed issuer_registry: its bytes equal the
     `issuer_registry.issuer_registry.mint` compiledCode of the published blueprint
     onchain/plutus.json, whose PlutusV3 hash is the run's registry policy id, and the context's
     ScriptInfo is `MintingScript` of that policy;
  2. evaluates that script on that context with `aiken uplc eval` (it must fail, as on the devnet);
  3. evaluates, on the same context, the issuer_registry of a temporary copy of onchain/ in which
     exactly one line, `not_small_order(datum.ipk_x, datum.ipk_y),` in lib/pop/registry.ak
     `register_ok`, is deleted (it must succeed). Before that, an unmodified copy built the same way
     must reproduce the deployed script byte for byte, so the build procedure is not a difference.

If 2 fails and 3 succeeds, the refused transaction breaks the small-order rule and no other rule
of the deployed script. The copies live in a temporary directory that is deleted; nothing under
onchain/ is modified and Python writes no bytecode (onchain/scripts is imported read-only).
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ONCHAIN = os.path.join(REPO, "onchain")
sys.path.insert(0, os.path.join(ONCHAIN, "scripts"))
import eval_ctx as E  # noqa: E402
import plutus_data as pd  # noqa: E402

SMALL_ORDER_LINE = "    not_small_order(datum.ipk_x, datum.ipk_y),\n"
CASES = ("identity", "order2")
MINT = "issuer_registry.issuer_registry.mint"


# ------------------------------------------------------------------------------- CBOR -> Data
def _decode(b: bytes, i: int):
    """One Plutus Data item of the CBOR `b` at offset `i`: `(value, next offset)`."""
    major, info = b[i] >> 5, b[i] & 0x1F
    i += 1
    if info < 24:
        arg = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        arg, i = int.from_bytes(b[i:i + size], "big"), i + size
    elif info == 31:
        arg = None  # indefinite length
    else:
        raise ValueError(f"unsupported CBOR additional information {info} at {i - 1}")
    if major == 0:
        return arg, i
    if major == 1:
        return -1 - arg, i
    if major == 2:
        if arg is not None:
            return b[i:i + arg], i + arg
        chunks = b""
        while b[i] != 0xFF:
            chunk, i = _decode(b, i)
            chunks += chunk
        return chunks, i + 1
    if major == 4:
        items = []
        if arg is None:
            while b[i] != 0xFF:
                v, i = _decode(b, i)
                items.append(v)
            return items, i + 1
        for _ in range(arg):
            v, i = _decode(b, i)
            items.append(v)
        return items, i
    if major == 5:
        pairs = []
        n = 0
        while (b[i] != 0xFF) if arg is None else (n < arg):
            k, i = _decode(b, i)
            v, i = _decode(b, i)
            pairs.append((k, v))
            n += 1
        return pd.Map(pairs), (i + 1 if arg is None else i)
    if major == 6:
        v, i = _decode(b, i)
        if 121 <= arg <= 127:
            return pd.Constr(arg - 121, v), i
        if 1280 <= arg <= 1400:
            return pd.Constr(arg - 1280 + 7, v), i
        if arg == 102:
            return pd.Constr(v[0], v[1]), i
        if arg == 2:
            return int.from_bytes(v, "big"), i
        if arg == 3:
            return -1 - int.from_bytes(v, "big"), i
        raise ValueError(f"unsupported CBOR tag {arg}")
    raise ValueError(f"unsupported CBOR major type {major}")


def decode_data(b: bytes):
    v, i = _decode(b, 0)
    if i != len(b):
        raise ValueError(f"{len(b) - i} trailing bytes")
    if pd.cbor(v) != b:
        # not a failure of the replay (the script sees the value, not the bytes); reported
        print("    note: the decoded context re-encodes to other bytes (encoding choices differ)")
    return v


# ------------------------------------------------------------------------------- builds
def build_registry(work: str, tag: str, delete_line: bool) -> tuple:
    """`(compiledCode hex, hash)` of issuer_registry built from a copy of onchain/."""
    copy = os.path.join(work, tag)
    shutil.copytree(ONCHAIN, copy, ignore=shutil.ignore_patterns("applied", "__pycache__", "plutus.json"))
    if delete_line:
        path = os.path.join(copy, "lib", "pop", "registry.ak")
        text = open(path).read()
        if text.count(SMALL_ORDER_LINE) != 1:
            raise SystemExit(f"lib/pop/registry.ak: the line {SMALL_ORDER_LINE.strip()!r} occurs "
                             f"{text.count(SMALL_ORDER_LINE)} times, expected once")
        open(path, "w").write(text.replace(SMALL_ORDER_LINE, "", 1))
    r = subprocess.run([E.AIKEN, "build"], cwd=copy, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"aiken build ({tag}) failed:\n{r.stdout}\n{r.stderr}")
    v = E.validator(json.load(open(os.path.join(copy, "plutus.json"))), MINT)
    if pd.script_hash_v3(v["compiledCode"]) != v["hash"]:
        raise SystemExit(f"{tag}: blueprint hash mismatch")
    return v["compiledCode"], v["hash"]


def main(argv) -> int:
    if not argv:
        print(__doc__)
        return 2
    deployed = E.validator(json.load(open(os.path.join(ONCHAIN, "plutus.json"))), MINT)
    failures = 0
    with tempfile.TemporaryDirectory(prefix="small_order_replay_") as work:
        code, h = build_registry(work, "unmodified", False)
        same = code == deployed["compiledCode"]
        print(f"onchain/plutus.json issuer_registry: {deployed['hash']} ({len(deployed['compiledCode']) // 2} bytes); "
              f"rebuilt from an unmodified copy: {h}, byte-identical: {same}")
        failures += not same
        m_code, m_hash = build_registry(work, "without_small_order", True)
        print(f"rebuilt without `{SMALL_ORDER_LINE.strip()}`: {m_hash} ({len(m_code) // 2} bytes)")
        files = {}
        for tag, c in (("deployed", deployed["compiledCode"]), ("mutant", m_code)):
            files[tag] = os.path.join(work, f"{tag}.hex")
            open(files[tag], "w").write(c)
        for run in argv:
            for case in CASES:
                err_path = os.path.join(run, "small-order", case, "build.err")
                print(f"{os.path.basename(run.rstrip('/'))} {case}:")
                if not os.path.exists(err_path):
                    print(f"    FAIL: {err_path} is missing")
                    failures += 1
                    continue
                err = open(err_path).read()
                args_b64 = re.search(r"Script base64 encoded arguments: (\S+)", err)
                bytes_b64 = re.search(r"Script base64 encoded bytes: (\S+)", err)
                if not (args_b64 and bytes_b64):
                    print("    FAIL: the build error does not carry the script and its arguments")
                    failures += 1
                    continue
                script = base64.b64decode(bytes_b64.group(1))
                script_hash = hashlib.blake2b(b"\x03" + script, digest_size=28).hexdigest()
                ctx = decode_data(base64.b64decode(args_b64.group(1)))
                if isinstance(ctx, list) and len(ctx) == 1:
                    ctx = ctx[0]
                purpose = ctx.fields[2] if isinstance(ctx, pd.Constr) and len(ctx.fields) == 3 else None
                minting = (isinstance(purpose, pd.Constr) and purpose.index == 0
                           and purpose.fields == [bytes.fromhex(deployed["hash"])])
                print(f"    the printed script: hash {script_hash}, equal to the blueprint's: "
                      f"{script.hex() == deployed['compiledCode']}; ScriptInfo MintingScript of it: {minting}")
                if script.hex() != deployed["compiledCode"] or not minting:
                    failures += 1
                    continue
                d = E.evaluate(files["deployed"], ctx)
                m = E.evaluate(files["mutant"], ctx)
                print(f"    deployed issuer_registry: ok={d['ok']} (CPU {d['cpu']:,}, memory {d['mem']:,}"
                      f"{', consumed when it failed' if not d['ok'] else ''})")
                print(f"    the same without the small-order line: ok={m['ok']} (CPU {m['cpu']:,}, memory {m['mem']:,})")
                failures += d["ok"] or not m["ok"]
    print("OK: each refused Register breaks only the small-order rule" if not failures else f"FAILED ({failures})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
