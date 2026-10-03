#!/usr/bin/env python3
"""Golden CBOR for the CIP-179 v5 label-17 example vectors, computed independently of the
Rust crate (tests/conformance.rs compares against it).

Independent choices on purpose:
  * encoder: the `cbor2` package, canonical mode (for the integer- and short-text-keyed maps of
    these vectors RFC 7049 length-first order and RFC 8949 bytewise order coincide);
  * bytes-vs-text: a string is a byte string iff it is lowercase hex of exactly 56 or 64
    characters (28/32 bytes) - true of every hash/tx id in these vectors and of no text field
    (unlike the crate, which walks the CDDL).

Usage: PYTHONPATH=<dir with cbor2> python3 gen_examples_cbor.py <examples dir> > examples_cbor.json
"""
import json
import os
import re
import sys
from importlib.metadata import version

import cbor2

HEX = re.compile(r"^[0-9a-f]+$")


def conv(v):
    if isinstance(v, bool) or v is None or isinstance(v, float):
        raise ValueError(f"not metadata: {v!r}")
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        if len(v) in (56, 64) and HEX.match(v):
            return bytes.fromhex(v)
        return v
    if isinstance(v, list):
        return [conv(x) for x in v]
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            key = int(k) if re.fullmatch(r"0|[1-9][0-9]*", k) else k
            out[key] = conv(x)
        return out
    raise ValueError(type(v))


def main():
    d = sys.argv[1]
    golden = {
        "_provenance": f"tests/data/gen_examples_cbor.py with cbor2 {version('cbor2')} (canonical=True); "
        "value = hex CBOR of the transaction metadata map {17: payload}",
    }
    for name in sorted(os.listdir(d)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(d, name)) as f:
            v = json.load(f)
        if set(v.keys()) != {"17"}:
            continue
        golden[name] = cbor2.dumps({17: conv(v["17"])}, canonical=True).hex()
    json.dump(golden, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
