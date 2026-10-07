#!/usr/bin/env bash
# Exercise install.sh's component-download path without touching .home.
#
#   verify/install_download_test.sh
#
# Runs the same helper as install.sh (lib.sh yaci_cli_download: package config +
# config/devnet.properties, clean environment), `download -c ogmios kupo` (~100 MB), into a
# throwaway YACI_CLI_HOME under $TMPDIR, applies fix_ogmios_layout and checks that Ogmios 7.0.0 /
# Kupo 2.12.0 were selected and run (aarch64-macos builds on macOS, x86_64-linux on Linux).
# The devnet must be stopped (yaci-cli binds port 10000). The throwaway home is deleted at exit.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)/lib.sh"

require_platform
lifecycle_lock
devnet_running && die "stop the devnet first (./stop.sh)"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/pop-dltest.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$POP_LOG_DIR"
logf="$POP_LOG_DIR/install-download-test-$(date -u +%Y%m%dT%H%M%SZ).log"

log "downloading ogmios + kupo into $tmp (log: $logf)"
t0="$(date +%s)"
( YACI_CLI_HOME="$tmp"; yaci_cli_download "$logf" ogmios kupo ) && rc=0 || rc=$?
log "download step returned $rc after $(( $(date +%s) - t0 ))s"
grep -aE "ogmios|kupo|Download|download" "$logf" | sed -e 's/\x1b\[[0-9;]*m//g' | grep -v '^\s*$' | tail -12 >&2 || true

echo "layout before fix: $(cd "$tmp/components/ogmios" 2>/dev/null && find . -maxdepth 3 -name ogmios -type f | head -3 | tr '\n' ' ')"
echo "archives left:     $(cd "$tmp" && find . -name '*.zip' -o -name '*.tar.gz' | tr '\n' ' ')"
fix_ogmios_layout "$tmp"
og="$("$tmp/components/ogmios/bin/ogmios" --version 2>&1 | head -1 || true)"
ku="$("$tmp/components/kupo/bin/kupo" --version 2>&1 | head -1 || true)"
kind() { if command -v file >/dev/null; then file -b "$1" | cut -d, -f1-2; else echo "file(1) not installed"; fi; }
echo "ogmios --version:  $og   ($(kind "$tmp/components/ogmios/bin/ogmios"))"
echo "kupo --version:    $ku   ($(kind "$tmp/components/kupo/bin/kupo"))"
echo "size:              $(du -sh "$tmp" | cut -f1)"
[ "$rc" -eq 0 ] && [ "${og#v7.0.0}" != "$og" ] && [ "${ku#v2.12.0}" != "$ku" ] ||
  die "download test failed (exit $rc, ogmios '$og', kupo '$ku')"
log "download test passed"
