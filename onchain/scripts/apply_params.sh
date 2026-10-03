#!/usr/bin/env bash
# Applies the pop_attest parameters (SPEC §6.2) and derives everything the off-chain side needs.
#
#   scripts/apply_params.sh <vk.json> [out_dir]        (run from onchain/; default out_dir: applied)
#
# vk.json: {"alpha": hex48, "beta": hex96, "gamma": hex96, "delta": hex96, "ic": [hex48 x 9]}
# (compressed points, arkworks `serialize_compressed`; 9 IC points for the 8-input attestation
# circuit). The key's shape is checked first (`plutus_data.py check-vk`: lengths, 9 IC points, no
# point at infinity); a key of another shape would deploy a pop_attest that rejects everything.
# registry_policy is the hash of this project's (unparameterized) issuer_registry.
#
# Writes to out_dir: plutus.json (blueprint with pop_attest applied), pop_attest.plutus and
# issuer_registry.plutus (cardano-cli text envelopes), summary.json. Prints the summary.
set -euo pipefail

AIKEN="${AIKEN:-$HOME/.aiken/bin/aiken}"
VK_JSON="${1:?usage: scripts/apply_params.sh <vk.json> [out_dir]}"
OUT="${2:-applied}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/.."

# Fails (and, with `set -e`, stops the script) unless the key has the SPEC §6.2 shape.
python3 scripts/plutus_data.py check-vk "$VK_JSON" >/dev/null
mkdir -p "$OUT"

"$AIKEN" build >/dev/null
REGISTRY_POLICY="$("$AIKEN" blueprint policy -m issuer_registry -v issuer_registry)"
REGISTRY_ADDR_TESTNET="$("$AIKEN" blueprint address -m issuer_registry -v issuer_registry)"
REGISTRY_ADDR_MAINNET="$("$AIKEN" blueprint address -m issuer_registry -v issuer_registry --mainnet)"

# 1st parameter: registry_policy (PolicyId = 28-byte ByteArray), 2nd: vk (VerifyingKey). The CBOR
# is assigned first: a failing command substitution inside an argument list would not stop the
# script under `set -e`, an assignment does.
POLICY_CBOR="$(python3 scripts/plutus_data.py policy-cbor "$REGISTRY_POLICY")"
VK_CBOR="$(python3 scripts/plutus_data.py vk-cbor "$VK_JSON")"
"$AIKEN" blueprint apply -m pop_attest -v pop_attest -o "$OUT/step1.json" "$POLICY_CBOR" >/dev/null 2>&1
"$AIKEN" blueprint apply -i "$OUT/step1.json" -m pop_attest -v pop_attest -o "$OUT/plutus.json" \
  "$VK_CBOR" >/dev/null 2>&1
rm -f "$OUT/step1.json"

POP_HASH="$("$AIKEN" blueprint hash -i "$OUT/plutus.json" -m pop_attest -v pop_attest)"
# `blueprint convert` reads <dir>/plutus.json, hence the applied blueprint's file name
"$AIKEN" blueprint convert -m pop_attest -v pop_attest "$OUT" > "$OUT/pop_attest.plutus"
"$AIKEN" blueprint convert -m issuer_registry -v issuer_registry . > "$OUT/issuer_registry.plutus"

python3 - "$OUT" "$REGISTRY_POLICY" "$REGISTRY_ADDR_TESTNET" "$REGISTRY_ADDR_MAINNET" "$POP_HASH" "$VK_JSON" <<'EOF'
import json, sys
sys.path.insert(0, "scripts")
import plutus_data as pd
out, policy, addr_t, addr_m, pop_hash, vk_json = sys.argv[1:]
bp = json.load(open(f"{out}/plutus.json"))
code = next(v for v in bp["validators"] if v["title"] == "pop_attest.pop_attest.withdraw")["compiledCode"]
assert pd.script_hash_v3(code) == pop_hash
vk = json.load(open(vk_json))
pd.check_vk(vk)  # already checked above; the summary must never describe a malformed key
assert len(vk["ic"]) - 1 == pd.ATTEST_PUBLIC_INPUTS
summary = {
    "issuer_registry": {"policy_id": policy, "script_hash": policy,
                        "address_testnet": addr_t, "address_mainnet": addr_m},
    "pop_attest": {"script_hash": pop_hash, "script_bytes": len(code) // 2,
                   "reward_address_testnet": pd.script_reward_address(pop_hash, False),
                   "reward_address_mainnet": pd.script_reward_address(pop_hash, True),
                   "circuit_id": pd.circuit_id(vk), "public_inputs": len(vk["ic"]) - 1},
}
json.dump(summary, open(f"{out}/summary.json", "w"), indent=1)
print(json.dumps(summary, indent=1))
EOF
