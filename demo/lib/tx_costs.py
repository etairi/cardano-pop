#!/usr/bin/env python3
"""Fee, size and redeemer execution units of every signed transaction `pop` wrote during the demo.

Read offline from the signed transaction files with `cardano-cli debug transaction view`
(no node needed). Usage:

    tx_costs.py <state>/tx > costs.tsv

Columns: dir, tx_id, fee_lovelace, size_bytes, redeemers ("purpose:{memory,steps}" per redeemer).
"""
import json
import os
import subprocess
import sys

CLI = os.environ.get("CARDANO_CLI", "cardano-cli")


def view(signed: str) -> dict:
    out = subprocess.run([CLI, "debug", "transaction", "view", "--tx-file", signed], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def txid(signed: str) -> str:
    out = subprocess.run([CLI, "conway", "transaction", "txid", "--tx-file", signed, "--output-json"],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)["txhash"]


def redeemers(v: dict) -> str:
    out = []
    for r in v.get("redeemers") or []:
        purpose = r.get("purpose") or r.get("redeemer purpose") or "?"
        if isinstance(purpose, dict):
            purpose = next(iter(purpose))
        units = r.get("execution units") or r.get("executionUnits") or r.get("redeemer", {}).get("execution units")
        out.append(f"{purpose}:{json.dumps(units, separators=(',', ':'))}")
    return " ".join(out)


def main(argv: list[str]) -> int:
    root = argv[0]
    print("dir\ttx_id\tfee_lovelace\tsize_bytes\tredeemers")
    for d in sorted(os.listdir(root)):
        signed = os.path.join(root, d, "signed.json")
        if not os.path.exists(signed):
            continue
        v = view(signed)
        size = len(bytes.fromhex(json.load(open(signed))["cborHex"]))
        fee = v["fee"].split()[0]
        print(f"{d}\t{txid(signed)}\t{fee}\t{size}\t{redeemers(v)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
