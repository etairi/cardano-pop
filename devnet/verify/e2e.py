#!/usr/bin/env python3
"""End-to-end verification of the PoC devnet. Run it through verify/e2e.sh (sources env.sh).

Checks, in order (ids appear in summary.json and VERIFIED.md):
  start       ./reset.sh: fresh genesis, whole stack ready
  tip         cardano-cli query tip
  params      genesis and protocol parameters match config/devnet.properties and fresh.cmds
  slots       slot.py vs cardano-cli query slot-number vs Ogmios eraSummaries vs admin API
  topup       ./topup.sh
  definition  label-17 survey definition (integer keys, key 9) via --metadata-cbor-file with the
              owner as --required-signer-hash; read back through Yaci Store, Ogmios and Kupo
  response    label-17 Keyholder response (role 4, credential [0, kh]) with kh as required signer
  order       5 chained txs in one block: /blocks/{n}/txs vs Ogmios vs Kupo transaction_index
  paging      /txs/metadata/labels/17 paging behaviour
  invalid     phase-2-invalid tx (is_valid = false) carrying label-17 metadata
  openapi     snapshot of the Yaci Store API description
  stop        ./stop.sh; status.sh exit 1; and an independent scan (no listener on the devnet ports,
              no program under the yaci home except client cardano-cli, no cwd inside it, no
              devnet.pgid record)
Each result is PASS or FAIL (something the demo relies on) or OBSERVED (behaviour that tx
builders and the tally must take into account). Exit code 1 if anything FAILs.
Outputs: logs/verify-<UTC>/{transcript.log, summary.json, *.json, work/}.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.realpath(__file__))
DEVNET = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(1, DEVNET)
import cip179_cbor as cb  # noqa: E402
import procs  # noqa: E402  (the platform's yaci-cli package)

E = os.environ
CLI, MAGIC = E["CARDANO_CLI"], E["TESTNET_MAGIC"]
STORE, KUPO, OGMIOS, SUBMIT, ADMIN = (E["YACI_STORE_URL"], E["KUPO_URL"], E["OGMIOS_URL"],
                                      E["SUBMIT_API_URL"], E["ADMIN_URL"])

# (program 1.1.0 (lam ctx (error))) -- `aiken uplc encode --cbor --hex` gives 450101002601, wrapped
# once more as a CBOR byte string for the cardano-cli text envelope.
ALWAYS_FAIL = {"type": "PlutusScriptV3", "description": "(program 1.1.0 (lam ctx (error)))",
               "cborHex": "46450101002601"}
ALWAYS_FAIL_HASH = "ebb18a12777410738fdeaa77ec0fd582685d677b6b34de9a6e3b6d7e"


class Run:
    def __init__(self, out: str):
        self.out = out
        self.work = os.path.join(out, "work")
        os.makedirs(self.work, exist_ok=True)
        self.results: list[dict] = []
        self.tlog = open(os.path.join(out, "transcript.log"), "w", encoding="utf-8")

    def log(self, msg: str) -> None:
        line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%SZ')}] {msg}"
        print(line, flush=True)
        self.tlog.write(line + "\n")
        self.tlog.flush()

    def save(self, name: str, data) -> str:
        path = os.path.join(self.out, name)
        if isinstance(data, (bytes, bytearray)):
            open(path, "wb").write(data)
        elif isinstance(data, str):
            open(path, "w", encoding="utf-8").write(data)
        else:
            open(path, "w", encoding="utf-8").write(json.dumps(data, indent=2) + "\n")
        return path

    def sh(self, args: list[str], check: bool = True, cwd: str | None = None) -> subprocess.CompletedProcess:
        self.tlog.write("$ " + " ".join(args) + "\n")
        p = subprocess.run(args, capture_output=True, text=True, cwd=cwd or self.work)
        self.tlog.write(p.stdout[-4000:] + (("\n[stderr] " + p.stderr[-4000:]) if p.stderr else "") +
                        f"\n[exit {p.returncode}]\n")
        self.tlog.flush()
        if check and p.returncode != 0:
            raise RuntimeError(f"{' '.join(args[:4])}... exit {p.returncode}: {p.stderr[-800:]}")
        return p

    def cli(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return self.sh([CLI, *args], check=check)

    def http(self, method: str, url: str, body: bytes | None = None,
             headers: dict | None = None, timeout: int = 30) -> tuple[int, bytes]:
        req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                status, data = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, data = e.code, e.read()
        self.tlog.write(f"{method} {url} -> {status} {data[:600]!r}\n")
        return status, data

    def get(self, path: str):
        status, data = self.http("GET", STORE + path)
        try:
            return status, json.loads(data)
        except ValueError:
            return status, data.decode("utf-8", "replace")

    def record(self, cid: str, status: str, summary: str, **details) -> None:
        assert status in ("PASS", "FAIL", "OBSERVED")
        self.results.append({"id": cid, "status": status, "summary": summary, "details": details})
        self.log(f"{status:8} {cid}: {summary}")

    def check(self, cid: str, ok: bool, summary: str, **details) -> bool:
        self.record(cid, "PASS" if ok else "FAIL", summary, **details)
        return ok


# ------------------------------------------------------------------------------------- helpers
def path(run: Run, name: str) -> str:
    return os.path.join(run.work, name)


def keygen(run: Run, name: str) -> str:
    run.cli("conway", "address", "key-gen", "--verification-key-file", path(run, f"{name}.vkey"),
            "--signing-key-file", path(run, f"{name}.skey"))
    return run.cli("conway", "address", "key-hash", "--payment-verification-key-file",
                   path(run, f"{name}.vkey")).stdout.strip()


def enterprise_addr(run: Run, name: str) -> str:
    run.cli("conway", "address", "build", "--payment-verification-key-file", path(run, f"{name}.vkey"),
            "--testnet-magic", MAGIC, "--out-file", path(run, f"{name}.addr"))
    return open(path(run, f"{name}.addr")).read().strip()


def utxos(run: Run, addr: str) -> dict:
    return json.loads(run.cli("conway", "query", "utxo", "--address", addr, "--testnet-magic", MAGIC,
                              "--output-json").stdout)


def largest_utxo(run: Run, addr: str) -> tuple[str, int]:
    u = utxos(run, addr)
    k = max(u, key=lambda k: u[k]["value"]["lovelace"])
    return k, u[k]["value"]["lovelace"]


def tip(run: Run) -> dict:
    return json.loads(run.cli("query", "tip", "--testnet-magic", MAGIC).stdout)


def txid_of(run: Run, signed: str) -> str:
    return json.loads(run.cli("conway", "transaction", "txid", "--tx-file", signed).stdout)["txhash"]


def build_sign_submit(run: Run, name: str, build_args: list[str], skeys: list[str]) -> str:
    body, signed = path(run, f"{name}.body"), path(run, f"{name}.signed")
    run.cli("conway", "transaction", "build", "--testnet-magic", MAGIC, *build_args, "--out-file", body)
    sign = ["conway", "transaction", "sign", "--tx-body-file", body, "--out-file", signed]
    for k in skeys:
        sign += ["--signing-key-file", path(run, f"{k}.skey")]
    run.cli(*sign)
    txid = txid_of(run, signed)
    run.cli("conway", "transaction", "submit", "--tx-file", signed, "--testnet-magic", MAGIC)
    return txid


def wait_tx(run: Run, txid: str, timeout: int = 90) -> dict:
    t0 = time.time()
    while time.time() - t0 < timeout:
        status, body = run.get(f"/txs/{txid}")
        if status == 200 and isinstance(body, dict):
            return body
        time.sleep(1)
    raise RuntimeError(f"tx {txid} not indexed by Yaci Store after {timeout}s")


def ogmios_block(run: Run, height: int) -> dict:
    return json.loads(run.sh(["node", os.path.join(HERE, "ogmios_block.mjs"), str(height)]).stdout)


def ogmios_rpc(run: Run, method: str, params: dict | None = None):
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params or {}, "id": 1}).encode()
    status, data = run.http("POST", OGMIOS, body, {"Content-Type": "application/json"})
    return json.loads(data)


def signed_body_field(signed: str, key: int):
    tx = cb.decode(bytes.fromhex(json.load(open(signed))["cborHex"]))
    return dict(tx[0]).get(key)


def required_signers_in_body(signed: str) -> list[str]:
    v = signed_body_field(signed, 14)
    if v is None:
        return []
    if isinstance(v, cb.Tagged):  # Conway sets: tag 258
        v = v.value
    return sorted(x.hex() for x in v)


def kupo_metadata(run: Run, slot: int, txid: str):
    status, data = run.http("GET", f"{KUPO}/metadata/{slot}?transaction_id={txid}")
    return json.loads(data)


# ------------------------------------------------------------------------------------- checks
def check_start(run: Run, args) -> None:
    if args.no_reset:
        p = run.sh([os.path.join(DEVNET, "status.sh")], check=False, cwd=DEVNET)
        run.check("start", p.returncode == 0, "devnet already running and healthy (--no-reset)")
        return
    t0 = time.time()
    p = run.sh([os.path.join(DEVNET, "reset.sh")], check=False, cwd=DEVNET)
    run.save("start.out.txt", p.stdout + "\n" + p.stderr)
    ok = run.check("start", p.returncode == 0,
                   f"./reset.sh (stop + fresh genesis + start) exit {p.returncode} after {time.time() - t0:.0f}s",
                   seconds=round(time.time() - t0))
    if not ok:
        raise SystemExit("devnet did not start")
    st = run.sh([os.path.join(DEVNET, "status.sh")], check=False, cwd=DEVNET)
    run.save("status.out.txt", st.stdout)


def check_tip_params(run: Run) -> dict:
    t = tip(run)
    run.save("tip.json", t)
    run.check("tip", t.get("era") == "Conway" and t.get("syncProgress") == "100.00",
              f"cardano-cli query tip: era {t.get('era')}, epoch {t.get('epoch')}, slot {t.get('slot')}, "
              f"block {t.get('block')}, syncProgress {t.get('syncProgress')}")

    sg = json.load(open(E["SHELLEY_GENESIS"]))
    cg = json.load(open(E["CONWAY_GENESIS"]))
    want_s = {"epochLength": 300, "securityParam": 1200, "slotLength": 1, "activeSlotsCoeff": 1, "networkMagic": 42}
    got_s = {k: sg.get(k) for k in want_s}
    want_c = {"govActionLifetime": 6, "govActionDeposit": 100000000, "dRepDeposit": 2000000, "dRepActivity": 100}
    got_c = {k: cg.get(k) for k in want_c}
    run.check("params.genesis", got_s == want_s and got_c == want_c,
              f"shelley-genesis {got_s}; conway-genesis {got_c}", systemStart=sg.get("systemStart"))

    run.cli("conway", "query", "protocol-parameters", "--testnet-magic", MAGIC, "--out-file", path(run, "pp.json"))
    pp = json.load(open(path(run, "pp.json")))
    run.save("protocol-parameters.json", pp)
    sel = {k: pp.get(k) for k in ["protocolVersion", "maxTxExecutionUnits", "maxBlockExecutionUnits", "maxTxSize",
                                  "govActionLifetime", "govActionDeposit", "dRepDeposit", "dRepActivity",
                                  "collateralPercentage", "maxCollateralInputs", "utxoCostPerByte"]}
    v3 = len(pp.get("costModels", {}).get("PlutusV3", []))
    ok = (sel["protocolVersion"] == {"major": 11, "minor": 0}
          and sel["maxTxExecutionUnits"] == {"memory": 16500000, "steps": 10000000000}
          and sel["maxBlockExecutionUnits"] == {"memory": 72000000, "steps": 20000000000}
          and sel["maxTxSize"] == 16384 and sel["govActionLifetime"] == 6
          and sel["govActionDeposit"] == 100000000 and sel["dRepDeposit"] == 2000000 and sel["dRepActivity"] == 100)
    run.check("params.protocol", ok, f"cardano-cli query protocol-parameters: {json.dumps(sel)}; "
              f"PlutusV3 cost model entries {v3}", plutusV3CostModelEntries=v3)
    return t


def check_slots(run: Run) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ms = int(now.timestamp()) * 1000
    s_cli = int(run.cli("query", "slot-number", "--testnet-magic", MAGIC, iso).stdout.strip())
    s_py = int(run.sh(["python3", os.path.join(DEVNET, "slot.py"), "to-slot", str(ms)]).stdout.strip())
    info = json.loads(run.sh(["python3", os.path.join(DEVNET, "slot.py"), "info"]).stdout)
    run.save("slot-info.json", info)
    run.check("slots.cli", s_cli == s_py, f"{iso}: cardano-cli query slot-number = {s_cli}, slot.py to-slot = {s_py}")

    eras = ogmios_rpc(run, "queryLedgerState/eraSummaries")
    run.save("ogmios-era-summaries.json", eras)
    summ = eras.get("result", [])
    ok = bool(summ) and all(e["parameters"]["slotLength"]["milliseconds"] == 1000 for e in summ) and \
        all(e["start"]["slot"] == 0 and e["start"]["time"]["seconds"] == 0 for e in summ) and \
        summ[-1]["parameters"]["epochLength"] == 300
    run.check("slots.eras", ok, f"Ogmios eraSummaries: {len(summ)} eras, all start at slot 0 / time 0 with "
              f"1000 ms slots; last era epochLength {summ[-1]['parameters']['epochLength'] if summ else '?'}, "
              f"safeZone {summ[-1]['parameters'].get('safeZone') if summ else '?'}")

    t = tip(run)
    now_py = int(run.sh(["python3", os.path.join(DEVNET, "slot.py"), "now"]).stdout.strip())
    ep_py = int(run.sh(["python3", os.path.join(DEVNET, "slot.py"), "epoch", str(t["slot"])]).stdout.strip())
    run.check("slots.tip", abs(now_py - t["slot"]) <= 3 and ep_py == t["epoch"],
              f"tip slot {t['slot']} vs slot.py now {now_py}; slot.py epoch(tip) {ep_py} vs tip epoch {t['epoch']}")
    status, admin = run.http("GET", f"{ADMIN}/local-cluster/api/admin/devnet")
    a = json.loads(admin)
    run.save("admin-devnet.json", a)
    run.check("slots.admin", a.get("startTime") * 1000 == info["systemStartPosixMs"]
              and a.get("securityParam") == 1200 and a.get("epochLength") == 300,
              f"admin API startTime {a.get('startTime')} s = systemStart {info['systemStart']}; "
              f"securityParam {a.get('securityParam')}, epochLength {a.get('epochLength')}")


def check_topup(run: Run) -> str:
    keygen(run, "pay")
    addr = enterprise_addr(run, "pay")
    p = run.sh([os.path.join(DEVNET, "topup.sh"), addr, "1000"], check=False, cwd=DEVNET)
    bal = sum(u["value"]["lovelace"] for u in utxos(run, addr).values())
    run.check("topup", p.returncode == 0 and bal == 1000_000_000,
              f"./topup.sh {addr} 1000 -> exit {p.returncode}; node balance {bal} lovelace",
              stderr=p.stderr.strip()[-400:])
    return addr


def readback(run: Run, cid: str, txid: str, signed: str, cbor_file: str, signer: str) -> dict:
    """Read a label-17 transaction back from Yaci Store, Ogmios and Kupo."""
    tx = wait_tx(run, txid)
    run.save(f"{cid}.yaci-tx.json", tx)
    body_signers = required_signers_in_body(signed)
    run.check(f"{cid}.body", body_signers == [signer],
              f"signed tx body field 14 (required_signers) = {body_signers}")
    have = {k: tx.get(k) for k in ["hash", "block_height", "slot", "invalid", "required_signers"]}
    run.check(f"{cid}.yaci.fields", all(k in tx for k in have) and tx["invalid"] is False
              and isinstance(tx["slot"], int) and isinstance(tx["block_height"], int),
              f"GET /txs/{{hash}} has hash, block_height, slot, invalid, required_signers: {json.dumps(have)}")
    run.record(f"{cid}.yaci.required_signers", "OBSERVED",
               f"Yaci Store /txs/{{hash}} required_signers = {tx.get('required_signers')!r} "
               f"although the body lists {body_signers}")
    st, mc = run.get(f"/txs/{txid}/metadata/cbor")
    run.save(f"{cid}.yaci-metadata-cbor.json", mc)
    sent = open(cbor_file, "rb").read()
    got = bytes.fromhex(mc[0]["metadata"]) if st == 200 and mc else b""
    decoded = cb.decode(got) if got else None
    keytypes = cb.map_key_types(decoded) if decoded else []
    run.check(f"{cid}.yaci.metadata_cbor", got == sent and all("types ['int']" in k for k in keytypes),
              f"GET /txs/{{hash}}/metadata/cbor: field 'metadata' ({len(got)} B) byte-identical to the "
              f"--metadata-cbor-file input: {got == sent}; map keys: {keytypes}")
    st, mj = run.get(f"/txs/{txid}/metadata")
    run.save(f"{cid}.yaci-metadata-json.json", mj)
    run.record(f"{cid}.yaci.metadata_json", "OBSERVED",
               "GET /txs/{hash}/metadata: JSON 'json_metadata' with string keys and 0x-prefixed bytes "
               f"(integer/text key distinction lost): {json.dumps(mj[0]['json_metadata'])[:160]}...")
    st, lab = run.get("/txs/metadata/labels/17?count=100")
    hit = [x for x in lab if x["tx_hash"] == txid] if isinstance(lab, list) else []
    run.check(f"{cid}.yaci.label17", len(hit) == 1 and bytes.fromhex(hit[0]["cbor_metadata"]) == sent,
              "GET /txs/metadata/labels/17 lists the tx with cbor_metadata identical to the input; fields "
              f"{sorted(hit[0].keys()) if hit else None}")
    ob = ogmios_block(run, tx["block_height"])
    run.save(f"{cid}.ogmios-block.json", ob)
    otx = [t for t in ob["transactions"] if t["id"] == txid]
    run.check(f"{cid}.ogmios.signers", bool(otx) and otx[0]["requiredExtraSignatories"] == [signer],
              f"Ogmios chain-sync block {ob['height']}: requiredExtraSignatories "
              f"{otx[0]['requiredExtraSignatories'] if otx else None}")
    if otx:
        lab17 = ((otx[0].get("metadata") or {}).get("labels") or {}).get("17", {})
        sent_map = dict(cb.decode(sent))[17][1][0]          # [tag, [item]] -> first item (pairs)
        sent_keys = [k for k, _ in sent_map]
        js = lab17.get("json")
        og_keys = sorted(int(k) for k in js[1][0].keys()) if isinstance(js, list) else None
        run.record(f"{cid}.ogmios.metadata", "OBSERVED",
                   f"Ogmios label 17 carries fields {sorted(lab17.keys())}; json item keys {og_keys} "
                   f"(strings in JSON) vs submitted integer keys {sent_keys}: entries holding byte strings "
                   f"are missing: {sorted(set(sent_keys) - set(og_keys or []))}")
    km = kupo_metadata(run, tx["slot"], txid)
    run.save(f"{cid}.kupo-metadata.json", km)
    kraw = cb.decode(bytes.fromhex(km[0]["raw"])) if km else None
    run.record(f"{cid}.kupo.metadata", "OBSERVED",
               f"Kupo /metadata/{{slot}}?transaction_id: hash {km[0]['hash'][:16] if km else None}..., raw "
               f"decodes to {cb.diag(kraw)[:150] if kraw else None}")
    return tx


def check_definition(run: Run, pay_addr: str, epoch: int) -> str:
    owner = keygen(run, "owner")
    cbor_file = path(run, "definition.meta.cbor")
    run.sh(["python3", os.path.join(HERE, "cip179_cbor.py"), "definition", "--owner", owner,
            "--end-epoch", str(epoch + 6), "--out", cbor_file])
    run.save("definition.meta.diag.txt",
             run.sh(["python3", os.path.join(HERE, "cip179_cbor.py"), "decode", "--file", cbor_file]).stdout)
    txin, _ = largest_utxo(run, pay_addr)
    txid = build_sign_submit(run, "definition", ["--tx-in", txin, "--change-address", pay_addr,
                                                 "--metadata-cbor-file", cbor_file,
                                                 "--required-signer-hash", owner], ["pay", "owner"])
    run.log(f"definition tx {txid}")
    readback(run, "definition", txid, path(run, "definition.signed"), cbor_file, owner)
    return txid


def check_response(run: Run, pay_addr: str, survey: str) -> str:
    kh = keygen(run, "kh")
    cbor_file = path(run, "response.meta.cbor")
    run.sh(["python3", os.path.join(HERE, "cip179_cbor.py"), "response", "--survey-tx", survey,
            "--survey-index", "0", "--kh", kh, "--answer", "0", "--out", cbor_file])
    txin, _ = largest_utxo(run, pay_addr)
    txid = build_sign_submit(run, "response", ["--tx-in", txin, "--change-address", pay_addr,
                                               "--metadata-cbor-file", cbor_file,
                                               "--required-signer-hash", kh], ["pay", "kh"])
    run.log(f"response tx {txid}")
    readback(run, "response", txid, path(run, "response.signed"), cbor_file, kh)
    return kh


def check_order(run: Run, pay_addr: str, survey: str, kh: str) -> None:
    txin, lovelace = largest_utxo(run, pay_addr)
    p = run.sh(["python3", os.path.join(HERE, "chain_txs.py"), "--addr", pay_addr,
                "--skey", path(run, "pay.skey"), "--kh-skey", path(run, "kh.skey"), "--kh", kh,
                "--utxo", txin, "--lovelace", str(lovelace), "--survey", survey, "--count", "5",
                "--dir", os.path.join(run.work, "chain")])
    chain = json.loads(p.stdout)
    run.save("order.chain.json", chain)
    run.check("order.submit", all(s["http"] == 202 for s in chain["submit"]),
              "5 chained txs submitted back-to-back to cardano-submit-api: "
              f"{[(s['http'], s['ms']) for s in chain['submit']]}")
    txs = [wait_tx(run, h) for h in chain["txids"]]
    blocks: dict[int, list[str]] = {}
    for h, t in zip(chain["txids"], txs):
        blocks.setdefault(t["block_height"], []).append(h)
    run.record("order.blocks", "OBSERVED", f"chained txs landed in blocks {sorted(blocks)} "
               f"({[len(v) for _, v in sorted(blocks.items())]} txs)")
    all_ok, details = True, []
    for b, ours in sorted(blocks.items()):
        st, listing = run.get(f"/blocks/{b}/txs")
        store_ids = [x["tx_hash"] for x in listing] if st == 200 else []
        ob = ogmios_block(run, b)
        st_h, by_hash = run.get(f"/blocks/{ob['id']}/txs")
        all_ok &= st_h == 200 and [x["tx_hash"] for x in by_hash] == store_ids
        run.save(f"order.block{b}.ogmios.json", ob)
        run.save(f"order.block{b}.yaci-txs.json", listing)
        og_ids = [t["id"] for t in ob["transactions"]]
        dep = [h for h in og_ids if h in ours]
        slot = ob["slot"]
        st_k, kd = run.http("GET", f"{KUPO}/matches/{pay_addr}?created_after={slot - 1}&created_before={slot + 1}")
        kupo_idx = {m["transaction_id"]: m["transaction_index"] for m in json.loads(kd)}
        kupo_ok = all(kupo_idx.get(h) == og_ids.index(h) for h in ours)
        ok = store_ids == og_ids and dep == ours and kupo_ok
        all_ok &= ok
        details.append({"block": b, "yaci": [x[:8] for x in store_ids], "ogmios": [x[:8] for x in og_ids],
                        "dependencyOrder": [x[:8] for x in ours], "hashSorted": [x[:8] for x in sorted(og_ids)],
                        "kupoTransactionIndex": {k[:8]: v for k, v in kupo_idx.items()}})
    run.check("order.listing", all_ok, "GET /blocks/{number}/txs == GET /blocks/{hash}/txs == Ogmios block "
              "order == spend-dependency order, and Kupo transaction_index == position in block",
              blocks=details)
    st, t0 = run.get(f"/txs/{chain['txids'][0]}")
    run.record("order.txindex", "OBSERVED", "GET /txs/{hash} has no tx-index field: "
               f"{sorted(k for k in t0.keys() if 'index' in k.lower()) or 'none'}")


def check_paging(run: Run) -> None:
    st, full = run.get("/txs/metadata/labels/17?count=100")
    ids = [x["tx_hash"] for x in full]
    pages, seen, n = {}, [], 1
    while n < 50:
        st, pg = run.get(f"/txs/metadata/labels/17?count=2&page={n}")
        if not pg:
            break
        pages[n] = [x["tx_hash"][:8] for x in pg]
        seen += [x["tx_hash"] for x in pg]
        n += 1
    st, p0 = run.get("/txs/metadata/labels/17?count=2&page=0")
    dups = sorted({h[:8] for h in seen if seen.count(h) > 1})
    missing = sorted(h[:8] for h in set(ids) - set(seen))
    run.save("paging.json", {"full": ids, "pages": pages, "page0": [x["tx_hash"][:8] for x in p0]})
    run.record("paging", "OBSERVED",
               f"labels/17: count=100 returned {len(ids)} txs; count=2 pages 1..{n - 1} returned {len(seen)} "
               f"entries, duplicates {dups}, missing {missing}; page=0 -> {[x['tx_hash'][:8] for x in p0]}",
               pages=pages)


def check_invalid(run: Run, pay_addr: str, survey: str) -> None:
    plutus = path(run, "always-fail.plutus")
    json.dump(ALWAYS_FAIL, open(plutus, "w"))
    h = run.cli("hash", "script", "--script-file", plutus).stdout.strip()
    run.check("invalid.script", h == ALWAYS_FAIL_HASH, f"always-fail PlutusV3 script hash {h}")
    run.cli("conway", "address", "build", "--payment-script-file", plutus, "--testnet-magic", MAGIC,
            "--out-file", path(run, "fail.addr"))
    fail_addr = open(path(run, "fail.addr")).read().strip()
    txin, _ = largest_utxo(run, pay_addr)
    lock = build_sign_submit(run, "lock", ["--tx-in", txin, "--tx-out", f"{fail_addr}+5000000",
                                           "--tx-out-inline-datum-value", "0", "--tx-out", f"{pay_addr}+5000000",
                                           "--change-address", pay_addr], ["pay"])
    wait_tx(run, lock)
    kh2 = keygen(run, "kh2")
    meta = path(run, "invalid.meta.cbor")
    run.sh(["python3", os.path.join(HERE, "cip179_cbor.py"), "response", "--survey-tx", survey,
            "--survey-index", "0", "--kh", kh2, "--answer", "1", "--out", meta])
    body, signed = path(run, "invalid.body"), path(run, "invalid.signed")
    run.cli("conway", "transaction", "build-raw", "--tx-in", f"{lock}#0", "--tx-in-script-file", plutus,
            "--tx-in-inline-datum-present", "--tx-in-redeemer-value", "0",
            "--tx-in-execution-units", "(500000000, 1000000)", "--tx-in-collateral", f"{lock}#1",
            "--tx-out", f"{pay_addr}+4000000", "--fee", "1000000", "--protocol-params-file", path(run, "pp.json"),
            "--metadata-cbor-file", meta, "--required-signer-hash", kh2, "--out-file", body)
    run.cli("conway", "transaction", "sign", "--tx-body-file", body, "--signing-key-file", path(run, "pay.skey"),
            "--signing-key-file", path(run, "kh2.skey"), "--out-file", signed)
    txid = txid_of(run, signed)
    p = run.cli("conway", "transaction", "submit", "--tx-file", signed, "--testnet-magic", MAGIC, check=False)
    run.check("invalid.reject_true", p.returncode != 0 and "ValidationTagMismatch (IsValid True)" in p.stderr,
              f"failing script with is_valid = true: node rejects it (exit {p.returncode}, "
              f"'ValidationTagMismatch (IsValid True)' in error: {'ValidationTagMismatch (IsValid True)' in p.stderr})")
    raw = bytearray(bytes.fromhex(json.load(open(signed))["cborHex"]))
    r = cb._Reader(bytes(raw))
    r.i = 1
    cb._item(r)
    cb._item(r)
    assert raw[0] == 0x84 and raw[r.i] == 0xF5, "unexpected tx layout"
    raw[r.i] = 0xF4  # is_valid := false (not covered by the body hash or the signatures)
    run.save("work/invalid.flipped.cbor", bytes(raw))
    st, resp = run.http("POST", SUBMIT, bytes(raw), {"Content-Type": "application/cbor"})
    run.check("invalid.accept_false", st == 202, f"same tx with is_valid = false via cardano-submit-api: HTTP {st} "
              f"{resp[:80]!r}", txid=txid)
    tx = wait_tx(run, txid)
    run.save("invalid.yaci-tx.json", tx)
    ob = ogmios_block(run, tx["block_height"])
    run.save("invalid.ogmios-block.json", ob)
    otx = [t for t in ob["transactions"] if t["id"] == txid]
    run.check("invalid.ogmios", bool(otx) and otx[0]["valid"] is False and otx[0]["spends"] == "collaterals",
              f"Ogmios block {ob['height']}: spends {otx[0]['spends'] if otx else None!r}, "
              f"metadata labels {otx[0]['metadataLabels'] if otx else None}")
    left = utxos(run, pay_addr)
    script_left = utxos(run, fail_addr)
    run.check("invalid.ledger", f"{lock}#1" not in left and f"{lock}#0" in script_left,
              f"collateral {lock[:8]}#1 consumed: {f'{lock}#1' not in left}; script UTxO {lock[:8]}#0 unspent: "
              f"{f'{lock}#0' in script_left}")
    run.record("invalid.yaci.flag", "OBSERVED",
               f"Yaci Store /txs/{{hash}} of the is_valid=false tx: invalid={tx.get('invalid')!r}, "
               f"outputs={tx.get('outputs')!r}, fees={tx.get('fees')} (= collateral), "
               f"required_signers={tx.get('required_signers')!r}")
    st1, m1 = run.get(f"/txs/{txid}/metadata/cbor")
    st2, lab = run.get("/txs/metadata/labels/17?count=100")
    st3, red = run.get(f"/txs/{txid}/redeemers")
    st4, btx = run.get(f"/blocks/{tx['block_height']}/txs")
    run.save("invalid.yaci-extra.json", {"metadata_cbor": m1, "redeemers": red, "block_txs_status": st4,
                                         "block_txs": btx if isinstance(btx, (list, dict)) else str(btx)[:500]})
    run.record("invalid.yaci.metadata", "OBSERVED",
               f"its label-17 metadata: /txs/{{hash}}/metadata/cbor -> {m1!r}; in labels/17 listing: "
               f"{any(x['tx_hash'] == txid for x in lab)}; /txs/{{hash}}/redeemers -> {red!r}; "
               f"/blocks/{tx['block_height']}/txs -> HTTP {st4}")


def check_info_action(run: Run, pay_addr: str) -> None:
    """Info action with a 100 ADA deposit: proposedIn / expiresAfter as the node and Yaci Store report them."""
    import functools
    import http.server
    import threading

    run.cli("conway", "stake-address", "key-gen", "--verification-key-file", path(run, "stake.vkey"),
            "--signing-key-file", path(run, "stake.skey"))
    run.cli("conway", "stake-address", "registration-certificate", "--stake-verification-key-file",
            path(run, "stake.vkey"), "--key-reg-deposit-amt", "2000000", "--out-file", path(run, "stake.cert"))
    txin, _ = largest_utxo(run, pay_addr)
    reg = build_sign_submit(run, "stakereg", ["--tx-in", txin, "--change-address", pay_addr, "--certificate-file",
                                              path(run, "stake.cert"), "--witness-override", "2"], ["pay", "stake"])
    wait_tx(run, reg)

    # Serve the anchor locally: cardano-cli 11 downloads some anchors during `transaction build`.
    anchor_dir = path(run, "anchor")
    os.makedirs(anchor_dir, exist_ok=True)
    doc = {"@context": {"@language": "en-us"}, "hashAlgorithm": "blake2b-256",
           "body": {"title": "PoC devnet check: Info action", "abstract": "Anchors a CIP-179 survey (devnet test)."}}
    open(os.path.join(anchor_dir, "info.jsonld"), "w").write(json.dumps(doc, indent=2) + "\n")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=anchor_dir)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/info.jsonld"
    try:
        h = run.cli("hash", "anchor-data", "--file-text", os.path.join(anchor_dir, "info.jsonld")).stdout.strip()
        run.cli("conway", "governance", "action", "create-info", "--testnet", "--governance-action-deposit",
                "100000000", "--deposit-return-stake-verification-key-file", path(run, "stake.vkey"),
                "--anchor-url", url, "--anchor-data-hash", h, "--out-file", path(run, "info.action"))
        txin, _ = largest_utxo(run, pay_addr)
        epoch_before = tip(run)["epoch"]
        txid = build_sign_submit(run, "info", ["--tx-in", txin, "--change-address", pay_addr,
                                               "--proposal-file", path(run, "info.action")], ["pay"])
        wait_tx(run, txid)
    finally:
        srv.shutdown()
    gs = json.loads(run.cli("conway", "query", "gov-state", "--testnet-magic", MAGIC).stdout)
    props = [p for p in gs.get("proposals", []) if p.get("actionId", {}).get("txId") == txid]
    run.save("info.gov-state-proposal.json", props)
    st, yp = run.get(f"/governance-state/proposals/{txid}/0")
    run.save("info.yaci-governance-state-proposal.json", yp)
    st2, yg = run.get(f"/governance/proposals/{txid}")
    run.save("info.yaci-governance-proposal.json", yg)
    p = props[0] if props else {}
    proposed, expires = p.get("proposedIn"), p.get("expiresAfter")
    deposit = p.get("proposalProcedure", {}).get("deposit")
    run.check("info.lifetime", proposed is not None and expires == proposed + 6 and deposit == 100000000,
              f"Info action {txid[:8]} (submitted in epoch {epoch_before}): cardano-cli query gov-state "
              f"proposedIn {proposed}, expiresAfter {expires} (= proposedIn + govActionLifetime 6), "
              f"deposit {deposit} lovelace", yaci_status=st, yaci=yp if isinstance(yp, dict) else str(yp)[:300])
    run.record("info.yaci", "OBSERVED", f"Yaci Store /governance-state/proposals/{{tx}}/0 -> HTTP {st}: "
               f"{json.dumps(yp)[:300] if st == 200 else yp}; /governance/proposals/{{tx}} -> HTTP {st2}")


def check_openapi(run: Run) -> None:
    status, data = run.http("GET", STORE.replace("/api/v1", "") + "/v3/api-docs")
    if status != 200:
        run.record("openapi", "OBSERVED", f"/v3/api-docs HTTP {status}")
        return
    doc = json.loads(data)
    run.save("yaci-store-openapi.json", doc)
    paths = sorted(f"{m.upper()} {p}" for p, v in doc.get("paths", {}).items() for m in v)
    run.save("yaci-store-api-paths.txt", "\n".join(paths) + "\n")
    run.record("openapi", "OBSERVED", f"Yaci Store /v3/api-docs: {len(paths)} operations saved")


# Every port a devnet process listens on (README "Ports and endpoints"; Yano only during bootstrap).
DEVNET_PORTS = (1337, 1442, 3001, 6060, 8080, 8090, 10000, 12788, 12798, 14447)


def leftovers() -> dict:
    """What of the devnet is still alive, found independently of stop.sh, status.sh and procs.py.

    Broader than procs.py on purpose: listeners on the devnet ports (whoever owns them), any process
    executing a program under the yaci home (real path or link) except the client cardano-cli, any
    process whose working directory is inside the yaci home, and the process-group record
    .home/run/devnet.pgid with the members of that group. Client cardano-cli processes are reported
    separately: other users of the devnet may run them at any time and they are not devnet processes.
    """
    home = os.path.realpath(os.path.join(DEVNET, ".home"))
    link = E["POP_YDK_LINK"].rstrip("/")
    roots = (home + "/", link + "/",
             os.path.join(os.path.realpath(os.path.dirname(link)), os.path.basename(link)) + "/")
    me = os.getpid()

    def lsof_records(args: list[str]) -> list[dict]:
        out = subprocess.run(["lsof", "-nP", *args, "-Fpcn"], capture_output=True, text=True).stdout
        recs, cur = [], {}
        for line in out.splitlines():
            tag, val = line[:1], line[1:]
            if tag == "p":
                cur = {"pid": int(val)}
            elif tag == "c":
                cur["cmd"] = val
            elif tag == "n":
                recs.append({**cur, "name": val})
        return recs

    ports = ",".join(str(p) for p in DEVNET_PORTS)
    listeners = sorted({f"{r['name']} {r.get('cmd')} (pid {r['pid']})"
                        for r in lsof_records([f"-iTCP:{ports}", "-sTCP:LISTEN"])})
    cwd = sorted({f"{r['pid']} {r.get('cmd')} cwd={r['name']}" for r in lsof_records(["-d", "cwd"])
                  if r["pid"] != me and (r["name"] + "/").startswith(roots)})
    programs, clients, table = [], [], []
    for line in subprocess.run(["ps", "-axww", "-o", "pid=,pgid=,command="],
                               capture_output=True, text=True).stdout.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit() or int(parts[0]) == me:
            continue
        table.append((int(parts[0]), int(parts[1]), parts[2]))
        prog = (procs.program_words(parts[2]) or [""])[0]   # after an x86_64 emulator, if any
        if prog.startswith(roots):
            (clients if os.path.basename(prog) == "cardano-cli" else programs).append(f"{parts[0]} {parts[2][:140]}")
    pgid_file = os.path.join(home, "run", "devnet.pgid")
    group = []
    if os.path.exists(pgid_file):
        text = open(pgid_file).read().strip()
        group = [f"{pid} {cmd[:100]}" for pid, pgid, cmd in table if text.isdigit() and pgid == int(text)]
    return {"listeners": listeners, "programs": programs, "cwd": cwd,
            "pgidFile": os.path.exists(pgid_file), "group": group, "clients": clients}


def check_stop(run: Run) -> None:
    p = run.sh([os.path.join(DEVNET, "stop.sh")], check=False, cwd=DEVNET)
    st = run.sh([os.path.join(DEVNET, "status.sh")], check=False, cwd=DEVNET)
    pids = [f for f in os.listdir(os.path.join(DEVNET, ".home", "pids")) if f.endswith(".pid")]
    left = leftovers()
    run.save("stop.leftovers.json", left)
    clean = not (left["listeners"] or left["programs"] or left["cwd"] or left["pgidFile"] or left["group"])
    run.check("stop", p.returncode == 0 and st.returncode == 1 and not pids and clean,
              f"./stop.sh exit {p.returncode}; ./status.sh exit {st.returncode} (1 = stopped); "
              f"pid files left: {pids}; independent scan: listeners on {len(DEVNET_PORTS)} devnet ports "
              f"{left['listeners']}, programs under the yaci home {left['programs']}, cwd inside it "
              f"{left['cwd']}, devnet.pgid present {left['pgidFile']}; client cardano-cli ignored: "
              f"{len(left['clients'])}", stop_output=(p.stdout + p.stderr)[-600:], leftovers=left)


def write_report(run: Run, summary: dict) -> str:
    """REPORT.md in the run directory: environment, results, exact commands, raw outputs."""
    out, work = run.out, run.work

    def rel(s: str) -> str:
        return s.replace(work + "/", "work/").replace(CLI, "$CARDANO_CLI").replace(DEVNET + "/", "")

    def raw(name: str, limit: int = 6000) -> str:
        p = os.path.join(out, name)
        if not os.path.exists(p):
            return "(missing)"
        text = open(p, encoding="utf-8", errors="replace").read()
        return text if len(text) <= limit else text[:limit] + f"\n... ({len(text)} bytes, truncated)"

    keep = ("reset.sh", "status.sh", "topup.sh", "stop.sh", "transaction build", "transaction sign",
            "transaction submit", "transaction txid", "query tip", "query slot-number", "query protocol-parameters",
            "query utxo", "chain_txs.py", "cip179_cbor.py", "ogmios_block.mjs", "hash script", "address build",
            "slot.py")
    cmds, last = [], None
    for line in open(os.path.join(out, "transcript.log"), encoding="utf-8", errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("$ ") and any(k in line for k in keep):
            item = rel(line)
        elif line.startswith(("GET ", "POST ")) and " -> " in line:
            item = rel(line.split(" -> ")[0] + " -> " + line.split(" -> ")[1].split(" ")[0])
        else:
            continue
        if item != last:
            cmds.append(item)
        last = item

    env0 = summary["environment"]
    res = summary["results"]
    count = {s: sum(r["status"] == s for r in res) for s in ("PASS", "FAIL", "OBSERVED")}
    lines = [
        f"# Devnet verification report: {os.path.basename(out)}",
        "",
        f"Generated by `verify/e2e.py`; raw files in `logs/{os.path.basename(out)}/`.",
        f"Duration {summary['seconds']} s. Result: {count['PASS']} PASS, {count['FAIL']} FAIL, "
        f"{count['OBSERVED']} OBSERVED.",
        "",
        "## Environment",
        "",
        "| item | value |",
        "|---|---|",
    ]
    lines += [f"| {k} | `{v}` |" for k, v in env0.items()]
    lines += [f"| uptime at end | `{summary['uptimeAtEnd']}` |", "", "## Results", "",
              "| status | check | result |", "|---|---|---|"]
    for r in res:
        lines.append(f"| {r['status']} | `{r['id']}` | {r['summary'].replace('|', '/')} |")
    lines += ["", "## Commands and HTTP calls (verbatim from transcript.log, consecutive repeats folded)", "",
              "```", *cmds, "```", ""]
    sections = [
        ("cardano-cli query tip (`tip.json`)", "tip.json"),
        ("slot.py info (`slot-info.json`)", "slot-info.json"),
        ("Ogmios queryLedgerState/eraSummaries (`ogmios-era-summaries.json`)", "ogmios-era-summaries.json"),
        ("Submitted definition metadata, decoded (`definition.meta.diag.txt`)", "definition.meta.diag.txt"),
        ("Yaci Store GET /txs/{hash}, definition tx (`definition.yaci-tx.json`)", "definition.yaci-tx.json"),
        ("Yaci Store GET /txs/{hash}/metadata/cbor (`definition.yaci-metadata-cbor.json`)",
         "definition.yaci-metadata-cbor.json"),
        ("Yaci Store GET /txs/{hash}/metadata (`definition.yaci-metadata-json.json`)",
         "definition.yaci-metadata-json.json"),
        ("Ogmios block of the definition tx (`definition.ogmios-block.json`)", "definition.ogmios-block.json"),
        ("Kupo GET /metadata/{slot}?transaction_id= (`definition.kupo-metadata.json`)", "definition.kupo-metadata.json"),
        ("Yaci Store GET /txs/{hash}, Keyholder response tx (`response.yaci-tx.json`)", "response.yaci-tx.json"),
        ("Yaci Store GET /txs/{hash}/metadata/cbor, response (`response.yaci-metadata-cbor.json`)",
         "response.yaci-metadata-cbor.json"),
        ("Chained txs as submitted (`order.chain.json`)", "order.chain.json"),
        ("Label-17 paging (`paging.json`)", "paging.json"),
        ("is_valid=false tx: Yaci Store GET /txs/{hash} (`invalid.yaci-tx.json`)", "invalid.yaci-tx.json"),
        ("is_valid=false tx: other Yaci Store calls (`invalid.yaci-extra.json`)", "invalid.yaci-extra.json"),
        ("is_valid=false tx: Ogmios block (`invalid.ogmios-block.json`)", "invalid.ogmios-block.json"),
        ("Startup output of ./reset.sh (`start.out.txt`)", "start.out.txt"),
        ("./status.sh while running (`status.out.txt`)", "status.out.txt"),
    ]
    for f in sorted(os.listdir(out)):
        if f.startswith("order.block") and f.endswith((".ogmios.json", ".yaci-txs.json")):
            sections.insert(12, (f"Block listing `{f}`", f))
    lines += ["## Raw outputs", ""]
    for title, f in sections:
        lines += [f"### {title}", "", "```", raw(f).rstrip("\n"), "```", ""]
    order = [r for r in res if r["id"] == "order.listing"]
    if order:
        lines += ["### order.listing details", "", "```", json.dumps(order[0]["details"], indent=2), "```", ""]
    path_ = os.path.join(out, "REPORT.md")
    open(path_, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    return path_


def versions(run: Run) -> dict:
    def first(args):
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=30).stdout.strip().splitlines()[0]
        except Exception as e:  # noqa: BLE001
            return f"error: {e}"
    home = os.path.join(DEVNET, ".home")
    return {
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "uptime": first(["uptime"]),
        "machine": f"{platform.system()} {platform.release()} {platform.machine()}",
        "cardano-node": first([E["CARDANO_NODE_BIN"], "--version"]),
        "cardano-cli": first([CLI, "--version"]),
        "ogmios": first([os.path.join(home, "components/ogmios/bin/ogmios"), "--version"]),
        "kupo": first([os.path.join(home, "components/kupo/bin/kupo"), "--version"]),
        "yaci-devkit": open(os.path.join(os.path.dirname(procs.default_yaci_cli()), "config", "version")).read().split()[0],
        "node": first(["node", "--version"]),
        "python": platform.python_version(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-reset", action="store_true", help="use the running devnet instead of a fresh one")
    ap.add_argument("--keep-running", action="store_true", help="do not stop the devnet at the end")
    args = ap.parse_args()
    out = os.path.join(DEVNET, "logs", "verify-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    os.makedirs(out, exist_ok=True)
    run = Run(out)
    env0 = versions(run)
    run.save("environment.json", env0)
    run.log(f"verification output: {out}")
    run.log(f"environment: {json.dumps(env0)}")
    t_start = time.time()
    try:
        check_start(run, args)
        t = check_tip_params(run)
        check_slots(run)
        pay = check_topup(run)
        survey = check_definition(run, pay, t["epoch"])
        kh = check_response(run, pay, survey)
        check_order(run, pay, survey, kh)
        check_paging(run)
        check_invalid(run, pay, survey)
        check_info_action(run, pay)
        check_openapi(run)
    except Exception as e:  # noqa: BLE001
        run.record("aborted", "FAIL", f"{type(e).__name__}: {e}")
    finally:
        if not args.keep_running:
            check_stop(run)
    summary = {"environment": env0, "uptimeAtEnd": versions(run)["uptime"],
               "seconds": round(time.time() - t_start), "results": run.results}
    run.save("summary.json", summary)
    run.log(f"report: {write_report(run, summary)}")
    fails = [r for r in run.results if r["status"] == "FAIL"]
    run.log(f"done in {summary['seconds']}s: {sum(r['status'] == 'PASS' for r in run.results)} PASS, "
            f"{len(fails)} FAIL, {sum(r['status'] == 'OBSERVED' for r in run.results)} OBSERVED -> {out}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
