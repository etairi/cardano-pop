#!/usr/bin/env bash
# Install (or check) everything the devnet needs. Idempotent: an existing complete install is only
# verified, nothing is downloaded again.
#
#   ./install.sh
#
# Platforms (lib.sh POP_PLATFORM): macOS arm64 and Linux x86_64 (glibc >= 2.34); any other
# platform is refused with a pointer to the Docker image.
#
# Steps:
#   1. npm ci: @bloxbean/yaci-devkit 0.12.0-beta5 exactly as pinned in package-lock.json
#      (wrapper + yaci-cli native binaries for macos-arm64 and linux-x64, 324 MB installed).
#   2. Short home link /tmp/pop-ydk -> .home (macOS unix-socket path limit).
#   3. yaci-cli `download` of the components that are missing, into .home: cardano-node 11.0.1
#      bundle, Yaci Store 2.0.1 native, Yano 0.1.0-pre6, and (via config/devnet.properties) Ogmios
#      7.0.0 and Kupo 2.12.0 instead of the beta5 defaults. yaci-cli picks the build for the
#      platform: on macOS the node's macOS x86_64 build (runs under Rosetta 2) and the aarch64-macos
#      Ogmios and Kupo (2.3 GB once extracted); on Linux the linux-amd64 node and the x86_64-linux
#      Ogmios and Kupo.
#   4. Ogmios fix: beta5 extracts the v7 zip into components/ogmios/v7.0.0/ and does not make it
#      executable; move bin/ and share/ up one level and chmod +x.
#   5. Delete leftover archives; print versions and disk usage.
# Runtime genesis/limit overrides live in config/devnet.properties and need no install step.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/lib.sh"

require_platform_prereqs
for tool in curl python3 lsof ps; do
  command -v "$tool" >/dev/null || die "missing tool: $tool"
done
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "python3 >= 3.9 required"
lifecycle_lock   # no start/stop/reset while installing (the download runs yaci-cli on port 10000)

# --- 1. npm package ------------------------------------------------------------------------------
pkg_version() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$1" 2>/dev/null || true; }
if [ -x "$YACI_CLI_BIN" ] &&
   [ "$(pkg_version "$POP_DEVNET_DIR/node_modules/@bloxbean/yaci-devkit/package.json")" = "$YACI_DEVKIT_VERSION" ] &&
   [ "$(pkg_version "$YACI_PKG_DIR/package.json")" = "$YACI_DEVKIT_VERSION" ]; then
  log "npm: @bloxbean/yaci-devkit $YACI_DEVKIT_VERSION present"
else
  command -v npm >/dev/null || die "npm is required for the first install (Node >= 20.8)"
  devnet_running && die "the devnet is running; ./stop.sh before reinstalling the npm package"
  log "npm: installing @bloxbean/yaci-devkit $YACI_DEVKIT_VERSION from package-lock.json"
  cache="$(mktemp -d "${TMPDIR:-/tmp}/pop-devnet-npm.XXXXXX")"
  (cd "$POP_DEVNET_DIR" && npm ci --no-audit --no-fund --cache "$cache") || { rm -rf "$cache"; die "npm ci failed"; }
  rm -rf "$cache"
  [ -x "$YACI_CLI_BIN" ] || die "npm ci finished but $YACI_CLI_BIN is missing"
fi

# --- 2. home link ----------------------------------------------------------------------------------
ensure_link
mkdir -p "$POP_LOG_DIR"

# --- 3./4. components --------------------------------------------------------------------------------
fix_ogmios_layout
if components_installed; then
  log "components: all present"
else
  devnet_running && die "components are missing but a devnet is running; ./stop.sh first
  (any yaci-cli command kills the PIDs in .home/pids and needs port 10000)"
  remove_stale_state
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  log "components: downloading (log: logs/install-$ts.log)"
  yaci_cli_download "$POP_LOG_DIR/install-$ts.log" node ogmios kupo yaci-store yano ||
    { tail -20 "$POP_LOG_DIR/install-$ts.log" >&2; die "yaci-cli download failed"; }
  fix_ogmios_layout
  components_installed || { tail -20 "$POP_LOG_DIR/install-$ts.log" >&2; die "components still missing after download"; }
  remove_stale_state      # nothing runs here; the download run may have written pid files
fi

# --- 5. cleanup and report -----------------------------------------------------------------------
find "$POP_HOME_REAL" -maxdepth 3 -type f \( -name '*.tar.gz' -o -name '*.zip' -o -name '*.tgz' \) \
  -print -delete 2>/dev/null | sed 's/^/deleted archive: /' >&2 || true

echo "yaci-devkit (npm):  $(sed -n 's/^tag=//p' "$YACI_PKG_CONFIG/version")"
echo "cardano-node:       $("$CARDANO_NODE_BIN" --version | head -1)"
echo "cardano-cli:        $("$CARDANO_CLI" --version | head -1)"
echo "ogmios:             $("$POP_HOME_REAL/components/ogmios/bin/ogmios" --version 2>&1 | head -1)"
echo "kupo:               $("$POP_HOME_REAL/components/kupo/bin/kupo" --version 2>&1 | head -1)"
echo "yaci-store, yano:   versions pinned in $YACI_PKG_CONFIG/download.properties:" \
  "$(grep -E '^(yaci.store.version|yano.version)=' "$YACI_PKG_CONFIG/download.properties" | tr '\n' ' ')"
echo "disk:               $(du -sh "$POP_HOME_REAL" | cut -f1) .home, $(du -sh "$POP_DEVNET_DIR/node_modules" | cut -f1) node_modules"
log "install complete"
