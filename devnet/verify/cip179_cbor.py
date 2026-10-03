#!/usr/bin/env python3
"""Minimal CIP-179 v5 label-17 metadata builder and CBOR decoder (stdlib only).

Used by verify/e2e.sh to check that integer-keyed CIP-179 maps survive cardano-cli
(--metadata-cbor-file) and Yaci Store unchanged. Not a general CIP-179 implementation.

Commands:
  definition --owner <kh hex> --end-epoch <n> [--out FILE]
      {17: [0, [survey_definition]]}: Keyholder-only (eligible_roles [4]) single-choice survey
      with the OPTIONAL key 9 personhood_policy of SPEC.md §7. The key-9 hashes are placeholders
      (0xaa.. script hash, 0xbb.. circuit id, 0xcc.. policy id, 0xdd.. asset name).
  response --survey-tx <txid hex> --survey-index <i> --kh <kh hex> --answer <option> [--out FILE]
      {17: [1, [survey_response]]}: Keyholder response, role 4, credential [0, kh].
  decode <hex> | decode --file FILE
      Diagnostic notation of a CBOR item; map keys print as `0:` for integers and `"0":` for
      text, so integer keys are visible.
  metadatum <FILE>
      Hex of the label-17 metadatum inside a {label: metadatum} CBOR file (what Yaci Store's
      /txs/{hash}/metadata/cbor returns as cbor_metadata, if it stores the inner item).
Without --out, the CBOR is written to stdout as hex.
"""

from __future__ import annotations

import argparse
import struct
import sys


# ---------------------------------------------------------------------------- encoder (RFC 8949)
def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 1 << 8:
        return bytes([(major << 5) | 24, n])
    if n < 1 << 16:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    if n < 1 << 32:
        return bytes([(major << 5) | 26]) + struct.pack(">I", n)
    if n < 1 << 64:
        return bytes([(major << 5) | 27]) + struct.pack(">Q", n)
    raise ValueError("integer too large for a CBOR head")


def encode(x) -> bytes:
    """Deterministic CBOR (RFC 8949 §4.2.1): definite lengths, minimal heads, sorted map keys."""
    if isinstance(x, bool) or x is None:
        raise TypeError("transaction_metadatum has no bool/null")
    if isinstance(x, int):
        return _head(0, x) if x >= 0 else _head(1, -1 - x)
    if isinstance(x, bytes):
        if len(x) > 64:
            raise ValueError("metadata byte strings are limited to 64 bytes")
        return _head(2, len(x)) + x
    if isinstance(x, str):
        b = x.encode("utf-8")
        if len(b) > 64:
            raise ValueError("metadata text is limited to 64 bytes")
        return _head(3, len(b)) + b
    if isinstance(x, (list, tuple)):
        return _head(4, len(x)) + b"".join(encode(v) for v in x)
    if isinstance(x, dict):
        items = sorted((encode(k), encode(v)) for k, v in x.items())  # bytewise key order
        return _head(5, len(items)) + b"".join(k + v for k, v in items)
    raise TypeError(f"cannot encode {type(x)}")


# ---------------------------------------------------------------------------- decoder
class _Reader:
    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def byte(self) -> int:
        b = self.d[self.i]
        self.i += 1
        return b

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.d):
            raise ValueError("truncated CBOR")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def arg(self, info: int):
        if info < 24:
            return info
        if info == 24:
            return self.byte()
        if info in (25, 26, 27):
            n = {25: 2, 26: 4, 27: 8}[info]
            return int.from_bytes(self.take(n), "big")
        if info == 31:
            return None  # indefinite length
        raise ValueError(f"reserved additional info {info}")


class Tagged:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value


BREAK = object()


def _item(r: _Reader):
    ib = r.byte()
    major, info = ib >> 5, ib & 31
    if major == 7 and info == 31:
        return BREAK
    n = r.arg(info)
    if major == 0:
        return n
    if major == 1:
        return -1 - n
    if major in (2, 3):
        if n is None:  # indefinite-length chunks
            chunks = []
            while (c := _item(r)) is not BREAK:
                chunks.append(c)
            return b"".join(chunks) if major == 2 else "".join(chunks)
        raw = r.take(n)
        return raw if major == 2 else raw.decode("utf-8")
    if major == 4:
        out = []
        if n is None:
            while (v := _item(r)) is not BREAK:
                out.append(v)
        else:
            out = [_item(r) for _ in range(n)]
        return out
    if major == 5:
        pairs = []
        if n is None:
            while (k := _item(r)) is not BREAK:
                pairs.append((k, _item(r)))
        else:
            pairs = [(_item(r), _item(r)) for _ in range(n)]
        return pairs  # list of pairs: keeps order and key types
    if major == 6:
        return Tagged(n, _item(r))
    if major == 7:
        return {20: False, 21: True, 22: None}.get(info, ("simple", info))
    raise ValueError("unreachable")


def decode(data: bytes):
    r = _Reader(data)
    v = _item(r)
    if r.i != len(data):
        raise ValueError(f"{len(data) - r.i} trailing bytes")
    return v


def diag(v) -> str:
    """CBOR diagnostic notation; maps decode to lists of (key, value) pairs."""
    if isinstance(v, bytes):
        return "h'" + v.hex() + "'"
    if isinstance(v, str):
        return '"' + v.replace('"', '\\"') + '"'
    if isinstance(v, Tagged):
        return f"{v.tag}({diag(v.value)})"
    if isinstance(v, list) and v and all(isinstance(p, tuple) and len(p) == 2 for p in v):
        return "{" + ", ".join(f"{diag(k)}: {diag(x)}" for k, x in v) + "}"
    if isinstance(v, list):
        return "[" + ", ".join(diag(x) for x in v) + "]"
    return repr(v)


def map_key_types(v, path="$") -> list[str]:
    """Paths and key types of every map in the item (for the integer-key check)."""
    out = []
    if isinstance(v, list) and v and all(isinstance(p, tuple) and len(p) == 2 for p in v):
        out.append(f"{path}: keys {[k for k, _ in v]} types {sorted({type(k).__name__ for k, _ in v})}")
        for k, x in v:
            out += map_key_types(x, f"{path}[{k!r}]")
    elif isinstance(v, list):
        for i, x in enumerate(v):
            out += map_key_types(x, f"{path}[{i}]")
    elif isinstance(v, Tagged):
        out += map_key_types(v.value, path)
    return out


# ---------------------------------------------------------------------------- CIP-179 payloads
def survey_definition(owner_kh: bytes, end_epoch: int) -> dict:
    personhood_policy = [
        b"\xaa" * 28,                     # pop_attest script hash (placeholder)
        b"\xbb" * 32,                     # circuit_id (placeholder)
        [[b"\xcc" * 28, b"\xdd" * 32]],   # [registry policy id, issuer NFT asset name]
        0,                                # sybil_model 0
    ]
    return {
        0: 5,                                         # spec_version
        1: [0, owner_kh],                             # owner credential (key hash)
        2: "PoC devnet check: one person, one vote",  # title
        3: "Integer-keyed CIP-179 v5 survey with personhood policy (key 9).",
        4: [4],                                       # eligible_roles: Keyholder
        5: end_epoch,                                 # end_epoch (inclusive)
        6: [0],                                       # public submission
        7: [[1, "Do you support the proposal?", ["YES", "NO", "ABSTAIN"]]],
        9: personhood_policy,                         # SPEC.md §7 (optional key 9)
    }


def survey_response(survey_tx: bytes, survey_index: int, kh: bytes, answer: int) -> dict:
    return {
        0: 5,                           # spec_version
        1: [survey_tx, survey_index],   # survey_ref
        2: 4,                           # role: Keyholder
        3: [0, kh],                     # credential [0, addr_keyhash]
        4: [[1, 0, answer]],            # single-choice answer to question 0
    }


def _hexbytes(s: str, n: int) -> bytes:
    b = bytes.fromhex(s)
    if len(b) != n:
        raise SystemExit(f"expected {n} bytes, got {len(b)}: {s}")
    return b


def _emit(data: bytes, out: str | None) -> None:
    if out:
        with open(out, "wb") as f:
            f.write(data)
    else:
        print(data.hex())


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("definition")
    a.add_argument("--owner", required=True)
    a.add_argument("--end-epoch", type=int, required=True)
    a.add_argument("--out")
    a = sub.add_parser("response")
    a.add_argument("--survey-tx", required=True)
    a.add_argument("--survey-index", type=int, default=0)
    a.add_argument("--kh", required=True)
    a.add_argument("--answer", type=int, default=0)
    a.add_argument("--out")
    a = sub.add_parser("decode")
    a.add_argument("hex", nargs="?")
    a.add_argument("--file")
    a = sub.add_parser("metadatum")
    a.add_argument("file")
    args = p.parse_args(argv)

    if args.cmd == "definition":
        payload = {17: [0, [survey_definition(_hexbytes(args.owner, 28), args.end_epoch)]]}
        _emit(encode(payload), args.out)
    elif args.cmd == "response":
        payload = {17: [1, [survey_response(_hexbytes(args.survey_tx, 32), args.survey_index,
                                             _hexbytes(args.kh, 28), args.answer)]]}
        _emit(encode(payload), args.out)
    elif args.cmd == "decode":
        data = open(args.file, "rb").read() if args.file else bytes.fromhex(args.hex.strip())
        v = decode(data)
        print(diag(v))
        for line in map_key_types(v):
            print(line)
    elif args.cmd == "metadatum":
        top = decode(open(args.file, "rb").read())
        (label, value), = top
        print(encode_decoded(value).hex())
    return 0


def encode_decoded(v) -> bytes:
    """Re-encode a decoded item deterministically (maps as pair lists keep their order)."""
    if isinstance(v, list) and v and all(isinstance(p, tuple) and len(p) == 2 for p in v):
        return _head(5, len(v)) + b"".join(encode_decoded(k) + encode_decoded(x) for k, x in v)
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(encode_decoded(x) for x in v)
    return encode(v)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
