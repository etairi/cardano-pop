#!/usr/bin/env node
// Fetch one block through Ogmios chain-sync and print its transactions in block order.
//
//   node verify/ogmios_block.mjs <block-height> [--raw]
//
// --raw prints the block exactly as Ogmios serves it (the form pop-cli's tally reads; used to
// capture test data), instead of the summary below.
// Looks up the block and its predecessor in Yaci Store (/blocks/{n}), intersects Ogmios
// chain-sync at the predecessor and reads the next block, so the transaction order is the node's
// own, independent of the indexer. Prints JSON:
//   {height, slot, id, transactions: [{index, id, valid, spends, requiredExtraSignatories,
//    metadataLabels, metadata, withdrawals, validityInterval}]}
// Ogmios v6/v7 JSON-RPC: findIntersection then nextBlock; the first nextBlock answers "backward"
// (to the intersection), the second "forward" with the block. Requires Node >= 22 (global WebSocket).

const OGMIOS = process.env.OGMIOS_WS_URL || "ws://localhost:1337";
const STORE = process.env.YACI_STORE_URL || "http://localhost:8080/api/v1";

const height = Number(process.argv[2]);
if (!Number.isInteger(height) || height < 1) {
  console.error("usage: ogmios_block.mjs <block-height >= 1>");
  process.exit(2);
}

async function storeBlock(id) {
  const r = await fetch(`${STORE}/blocks/${id}`);
  if (!r.ok) throw new Error(`Yaci Store /blocks/${id}: HTTP ${r.status}`);
  return r.json();
}

function rpc(ws, method, params, id) {
  return new Promise((resolve, reject) => {
    const onMsg = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id !== id) return;
      ws.removeEventListener("message", onMsg);
      if (m.error) reject(new Error(`${method}: ${JSON.stringify(m.error)}`));
      else resolve(m.result);
    };
    ws.addEventListener("message", onMsg);
    ws.send(JSON.stringify({ jsonrpc: "2.0", method, params, id }));
  });
}

const blk = await storeBlock(height);
const prev = await storeBlock(blk.previous_block);
const ws = new WebSocket(OGMIOS);
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
try {
  await rpc(ws, "findIntersection", { points: [{ slot: prev.slot, id: prev.hash }] }, 1);
  let res = await rpc(ws, "nextBlock", {}, 2);
  if (res.direction === "backward") res = await rpc(ws, "nextBlock", {}, 3);
  const b = res.block;
  if (b.id !== blk.hash) throw new Error(`Ogmios returned block ${b.id}, Yaci Store says ${blk.hash}`);
  if (process.argv.includes("--raw")) {
    console.log(JSON.stringify(b, null, 1));
    process.exit(0);
  }
  const out = {
    height: b.height,
    slot: b.slot,
    id: b.id,
    transactions: (b.transactions || []).map((t, index) => ({
      index,
      id: t.id,
      // Ogmios marks a phase-2-invalid transaction by spending its collaterals.
      valid: t.spends !== "collaterals",
      spends: t.spends,
      requiredExtraSignatories: t.requiredExtraSignatories || [],
      metadataLabels: t.metadata ? Object.keys(t.metadata.labels || {}) : [],
      // As served by Ogmios with yaci-cli's flags (no --include-metadata-cbor): labels carry a
      // best-effort "json" rendering, which is lossy for CIP-179 payloads (see README).
      metadata: t.metadata || null,
      withdrawals: t.withdrawals || {},
      validityInterval: t.validityInterval || {},
    })),
  };
  console.log(JSON.stringify(out, null, 2));
} finally {
  ws.close();
}
