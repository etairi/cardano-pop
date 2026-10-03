#!/usr/bin/env bash
# Throw the chain away and start a fresh one.
#
#   ./reset.sh [--timeout <s>]   full restart: ./stop.sh, delete the cluster folder (node DB,
#                                genesis, Kupo and Yaci Store databases), ./start.sh (new genesis).
#                                Use it after editing config/devnet.properties or config/fresh.cmds.
#   ./reset.sh --in-place [--timeout <s>]
#                                while running: POST $ADMIN_URL/local-cluster/api/admin/devnet/reset.
#                                yaci-cli keeps running and restarts node, submit-api, Ogmios, Kupo
#                                and Yaci Store on a new genesis (deletes node, Yano and Yaci Store
#                                data). About 30 s. It reuses the settings yaci-cli loaded when it
#                                started, so edits to config/ are NOT applied.
# --timeout: readiness timeout in seconds, a positive integer (default 300). Arguments are checked
# before anything is stopped.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/lib.sh"

in_place=0 timeout=300
while [ $# -gt 0 ]; do
  case "$1" in
    --in-place) in_place=1 ;;
    --timeout)
      is_positive_int "${2:-}" 6 || die "--timeout needs a positive integer number of seconds, got '${2:-}'"
      timeout=$((10#$2))
      shift ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

# Held until this script exits; ./stop.sh below inherits it and ./start.sh keeps it across exec.
lifecycle_lock

if [ "$in_place" -eq 1 ]; then
  devnet_running || die "--in-place needs a running devnet (./start.sh)"
  log "POST $ADMIN_URL/local-cluster/api/admin/devnet/reset"
  t0="$(date +%s)"
  resp="$(curl -fsS --max-time "$timeout" -X POST "$ADMIN_URL/local-cluster/api/admin/devnet/reset")" ||
    die "admin reset request failed"
  log "admin API answered '$resp' after $(( $(date +%s) - t0 ))s"
  rm -f "$POP_RUN_DIR/last-stop.json"
  wait_healthy "$timeout" || die "devnet not healthy after the in-place reset"
  log "devnet ready after $(( $(date +%s) - t0 ))s (in-place reset)"
  health_check || true
  python3 "$POP_DEVNET_DIR/slot.py" summary
  exit 0
fi

"$POP_DEVNET_DIR/stop.sh"
rm -rf "$POP_HOME_REAL/local-clusters/default" "$POP_RUN_DIR/last-stop.json"
log "cluster data deleted"
exec "$POP_DEVNET_DIR/start.sh" --fresh --timeout "$timeout"
