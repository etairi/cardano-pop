#!/usr/bin/env python3
"""Fee, size and redeemer execution units of every signed transaction pop wrote (offline:
cardano-cli debug transaction view needs no node). Usage: tx_costs.py <state>/tx > costs.tsv"""
import json, os, subprocess, sys

CLI = os.environ.get("CARDANO_CLI", "cardano-cli")
root = sys.argv[1]
print("dir\ttx_id\tfee_lovelace\tsize_bytes\tredeemers")
for d in sorted(os.listdir(root)):
    signed = os.path.join(root, d, "signed.json")
    if not os.path.exists(signed):
        continue
    view = json.loads(subprocess.run([CLI, "debug", "transaction", "view", "--tx-file", signed], capture_output=True, text=True, check=True).stdout)
    txid = json.loads(subprocess.run([CLI, "conway", "transaction", "txid", "--tx-file", signed, "--output-json"], capture_output=True, text=True, check=True).stdout)["txhash"]
    size = len(bytes.fromhex(json.load(open(signed))["cborHex"]))
    reds = []
    for r in view.get("redeemers") or []:
        purpose = r.get("purpose") or r.get("redeemer purpose") or "?"
        if isinstance(purpose, dict):
            purpose = next(iter(purpose))
        units = r.get("execution units") or r.get("executionUnits") or r.get("redeemer", {}).get("execution units")
        reds.append(f"{purpose}:{json.dumps(units, separators=(',', ':'))}")
    print(f"{d}\t{txid}\t{view['fee'].split()[0]}\t{size}\t{' '.join(reds)}")
