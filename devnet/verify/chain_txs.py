#!/usr/bin/env python3
"""Build N chained transactions offline and submit them back-to-back (block-order probe).

Transaction i spends output #0 of transaction i-1, so the ledger forces their order inside a
block: any listing that claims block order must show them as 0, 1, ..., N-1. Each transaction
carries a CIP-179 Keyholder response (label 17, role 4, credential [0, kh]) to `--survey`, with
kh in required_signers (--required-signer-hash) and answer i % 3.

    chain_txs.py --addr ADDR --skey pay.skey --kh-skey kh.skey --kh HEX --utxo TXID#IX \
                 --lovelace N --survey TXID --count 5 --fee 250000 --dir OUT

Uses $CARDANO_CLI (build-raw, sign, txid) and POSTs the raw CBOR to $SUBMIT_API_URL
(cardano-submit-api, Content-Type application/cbor). Prints JSON
{"txids": [...], "submit": [{"txid", "http", "ms"}]} on stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import cip179_cbor  # noqa: E402

CLI = os.environ["CARDANO_CLI"]
SUBMIT = os.environ.get("SUBMIT_API_URL", "http://localhost:8090/api/submit/tx")


def cli(*args: str) -> str:
    return subprocess.run([CLI, *args], check=True, capture_output=True, text=True).stdout


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--addr", required=True)
    p.add_argument("--skey", required=True)
    p.add_argument("--kh-skey", required=True)
    p.add_argument("--kh", required=True)
    p.add_argument("--utxo", required=True)
    p.add_argument("--lovelace", type=int, required=True)
    p.add_argument("--survey", required=True)
    p.add_argument("--count", type=int, default=5)
    p.add_argument("--fee", type=int, default=250_000)
    p.add_argument("--dir", required=True)
    a = p.parse_args()
    os.makedirs(a.dir, exist_ok=True)

    txin, value, txids, blobs = a.utxo, a.lovelace, [], []
    for i in range(a.count):
        meta = os.path.join(a.dir, f"chain{i}.meta.cbor")
        with open(meta, "wb") as f:
            f.write(cip179_cbor.encode({17: [1, [cip179_cbor.survey_response(
                bytes.fromhex(a.survey), 0, bytes.fromhex(a.kh), i % 3)]]}))
        value -= a.fee
        body, signed = os.path.join(a.dir, f"chain{i}.body"), os.path.join(a.dir, f"chain{i}.signed")
        cli("conway", "transaction", "build-raw", "--tx-in", txin, "--tx-out", f"{a.addr}+{value}",
            "--fee", str(a.fee), "--metadata-cbor-file", meta, "--required-signer-hash", a.kh,
            "--out-file", body)
        cli("conway", "transaction", "sign", "--tx-body-file", body, "--signing-key-file", a.skey,
            "--signing-key-file", a.kh_skey, "--out-file", signed)
        txid = json.loads(cli("conway", "transaction", "txid", "--tx-file", signed, "--output-json"))["txhash"]
        txids.append(txid)
        blobs.append(bytes.fromhex(json.load(open(signed))["cborHex"]))
        txin = f"{txid}#0"

    results = []
    for txid, blob in zip(txids, blobs):
        t0 = time.perf_counter()
        req = urllib.request.Request(SUBMIT, data=blob, headers={"Content-Type": "application/cbor"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                code = r.status
                r.read()
        except urllib.error.HTTPError as e:
            code = e.code
            print(f"submit {txid}: HTTP {code} {e.read()[:300]!r}", file=sys.stderr)
        results.append({"txid": txid, "http": code, "ms": round((time.perf_counter() - t0) * 1000, 1)})
    print(json.dumps({"txids": txids, "finalUtxo": f"{txids[-1]}#0", "finalLovelace": value,
                      "submit": results}, indent=2))
    return 0 if all(r["http"] == 202 for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
