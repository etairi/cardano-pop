# shellcheck shell=bash
# Client environment for the local PoC devnet (Yaci DevKit 0.12.0-beta5, no Docker).
#
#   source devnet/env.sh          # from bash or zsh
#
# Only exports variables; it starts nothing and creates nothing. All values except the short
# YACI_CLI_HOME link are derived from this file's location, so the checkout can live anywhere.
# Overridable before sourcing: POP_YDK_LINK (default /tmp/pop-ydk).

# --- locate this checkout (bash: BASH_SOURCE; zsh: %x prompt expansion) ------------------------
if [ -n "${BASH_SOURCE:-}" ]; then
  _pop_env_file="${BASH_SOURCE[0]}"
elif [ -n "${ZSH_VERSION:-}" ]; then
  eval '_pop_env_file="${(%):-%x}"'
else
  _pop_env_file="$0"
fi
POP_DEVNET_DIR="$(cd "$(dirname "$_pop_env_file")" && pwd -P)"
unset _pop_env_file
export POP_DEVNET_DIR

# --- Yaci DevKit home ------------------------------------------------------------------------
# The real home is $POP_DEVNET_DIR/.home. yaci-cli runs with YACI_CLI_HOME set to a short symlink
# because macOS limits unix-socket paths to 104 bytes (sun_path) and the node socket lives inside
# the home. start.sh / install.sh (re)create the link; /tmp is wiped on reboot.
export POP_YDK_LINK="${POP_YDK_LINK:-/tmp/pop-ydk}"
export YACI_CLI_HOME="$POP_YDK_LINK"
export POP_DEVNET_CLUSTER="$YACI_CLI_HOME/local-clusters/default"

# --- cardano-node / cardano-cli --------------------------------------------------------------
export TESTNET_MAGIC=42
export CARDANO_NODE_NETWORK_ID=42            # lets cardano-cli omit --testnet-magic 42
export CARDANO_NODE_SOCKET_PATH="$POP_DEVNET_CLUSTER/node/node.sock"
export CARDANO_CLI="$POP_DEVNET_DIR/.home/cardano-node/bin/cardano-cli"   # cardano-cli 11.0.0.0
export CARDANO_NODE_BIN="$POP_DEVNET_DIR/.home/cardano-node/bin/cardano-node"

# --- HTTP / WebSocket endpoints (all bound to localhost) --------------------------------------
export YACI_STORE_URL="http://localhost:8080/api/v1"   # Blockfrost-like indexer API
export OGMIOS_URL="http://localhost:1337"              # JSON-RPC over HTTP; WebSocket below
export OGMIOS_WS_URL="ws://localhost:1337"
export KUPO_URL="http://localhost:1442"
export ADMIN_URL="http://localhost:10000"              # yaci-cli admin API (topup, reset, info)
export SUBMIT_API_URL="http://localhost:8090/api/submit/tx"   # cardano-submit-api

# --- genesis files of the running chain (rewritten on every fresh start) ---------------------
export GENESIS_DIR="$POP_DEVNET_CLUSTER/node/genesis"
export BYRON_GENESIS="$GENESIS_DIR/byron-genesis.json"
export SHELLEY_GENESIS="$GENESIS_DIR/shelley-genesis.json"
export ALONZO_GENESIS="$GENESIS_DIR/alonzo-genesis.json"
export CONWAY_GENESIS="$GENESIS_DIR/conway-genesis.json"
