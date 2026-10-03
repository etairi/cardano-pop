#!/usr/bin/env bash
# Start the local PoC devnet in the background and wait until it is ready.
#
#   ./start.sh                 fresh chain (new genesis; all previous chain/indexer data deleted)
#   ./start.sh --resume        continue the existing chain (only within the 1 h stability window)
#   options: --timeout <s>     readiness timeout, a positive integer (default 300)
#            --force           with --resume: skip the stability-window check
#
# Stack: cardano-node 11.0.1 (block producer, companion mode), cardano-submit-api, Ogmios 7.0.0,
# Kupo 2.12.0 and Yaci Store 2.0.1 (tx evaluation through Ogmios), managed by yaci-cli
# 0.12.0-beta5. Ready means: yaci-cli finished its startup sequence and node, Ogmios, Kupo and
# Yaci Store are synced (lib.sh health_check) for three consecutive probes.
# The devnet runs in its own session: Ctrl-C or closing the terminal stops only this script.
# Output: logs/yaci-cli-<UTC timestamp>.log, also reachable as logs/yaci-cli.log.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/lib.sh"

mode=fresh timeout=300 force=0
while [ $# -gt 0 ]; do
  case "$1" in
    --resume) mode=resume ;;
    --fresh) mode=fresh ;;
    --timeout)
      is_positive_int "${2:-}" 6 || die "--timeout needs a positive integer number of seconds, got '${2:-}'"
      timeout=$((10#$2))
      shift ;;
    --force) force=1 ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

require_platform
components_installed || die "components missing; run ./install.sh first"
lifecycle_lock
running="$(devnet_pids | paste -sd' ' -)"   # one snapshot for the test and the message
[ -z "$running" ] || die "the devnet is already running (pids: $running); use ./stop.sh or ./reset.sh"
ensure_link
remove_stale_state
mkdir -p "$POP_LOG_DIR" "$POP_RUN_DIR"

if [ "$mode" = fresh ]; then
  # yaci-cli's create-node -o deletes the cluster folder too; deleting it here also removes the
  # Kupo and Yaci Store databases of the previous chain even if create-node fails early.
  rm -rf "$POP_HOME_REAL/local-clusters/default" "$POP_RUN_DIR/last-stop.json"
  cmds="$POP_CONFIG_DIR/fresh.cmds"
else
  [ -f "$SHELLEY_GENESIS" ] || die "no existing chain to resume; run ./start.sh (fresh)"
  if [ "$force" -eq 0 ]; then
    # The node can forge again only if the wall-clock slot is within 3k/f slots of its tip.
    rc=0
    window="$(stability_window)" || rc=$?
    case "$rc" in
      0) log "$window" ;;
      1) log "$window"; die "resume refused: the gap exceeds the stability window, so the node cannot forecast its ledger view and the chain would stay frozen at its old tip (use --force to try anyway, or start fresh)" ;;
      *) log "warning: $window; cannot check the stability window before resuming" ;;
    esac
  fi
  cmds="$POP_CONFIG_DIR/resume.cmds"
fi

ts="$(date -u +%Y%m%dT%H%M%SZ)"
logfile="$POP_LOG_DIR/yaci-cli-$ts.log"
[ ! -e "$logfile" ] || logfile="$POP_LOG_DIR/yaci-cli-$ts-$$.log"
# Point logs/yaci-cli.log at the new log atomically (rename over the old link).
ln -s "$(basename "$logfile")" "$POP_LOG_DIR/.yaci-cli.log.$$"
mv -f "$POP_LOG_DIR/.yaci-cli.log.$$" "$POP_LOG_DIR/yaci-cli.log"
log "starting devnet ($mode) with $(basename "$cmds"); log: $logfile"
t0="$(date +%s)"
# yaci-cli runs in a new session (lib.sh yaci_cli_exec --new-session), so terminal signals never
# reach the devnet; SIGHUP is ignored as well (like nohup). The launcher records the session's
# process group in $POP_PGID_FILE.
( trap '' HUP; yaci_cli_exec --new-session script "$cmds" ) >"$logfile" 2>&1 </dev/null &
launcher=$!

on_signal() {
  trap - INT TERM
  log "interrupted ($1): start.sh stops waiting, but the devnet runs in its own session and keeps starting in the background (log: $logfile)"
  log "check it with ./status.sh; stop it with ./stop.sh"
  exit "$2"
}
trap 'on_signal SIGINT 130' INT
trap 'on_signal SIGTERM 143' TERM

# Wait until the launcher recorded the group and exec'd yaci-cli (normally well under a second).
i=0
until [ -s "$POP_PGID_FILE" ] && [ -n "$(devnet_pids)" ]; do
  if ! kill -0 "$launcher" 2>/dev/null; then
    tail -25 "$logfile" | sed -e 's/\x1b\[[0-9;]*m//g' >&2
    die "yaci-cli exited right after launch (log: $logfile)"
  fi
  [ "$i" -lt 100 ] || die "yaci-cli not visible 20 s after launch (log: $logfile); inspect, then ./stop.sh"
  sleep 0.2
  i=$((i + 1))
done
pgid="$(cat "$POP_PGID_FILE")"
printf '{"mode":"%s","startedAt":"%s","launcherPid":%s,"pgid":%s,"log":"%s"}\n' \
  "$mode" "$ts" "$launcher" "$pgid" "$logfile" >"$POP_RUN_DIR/last-start.json"

if ! wait_ready "$logfile" "$timeout"; then
  log "devnet did not become ready; last log lines:"
  tail -25 "$logfile" | sed -e 's/\x1b\[[0-9;]*m//g' >&2
  health_check >&2 || true
  die "start failed (processes left running; inspect, then ./stop.sh)"
fi
trap - INT TERM

elapsed=$(( $(date +%s) - t0 ))
log "devnet ready after ${elapsed}s ($mode)"
health_check || true
python3 "$POP_DEVNET_DIR/slot.py" summary
cat <<EOF
endpoints:  YACI_STORE_URL=$YACI_STORE_URL  OGMIOS_URL=$OGMIOS_URL  KUPO_URL=$KUPO_URL  ADMIN_URL=$ADMIN_URL
socket:     CARDANO_NODE_SOCKET_PATH=$CARDANO_NODE_SOCKET_PATH  (testnet magic $TESTNET_MAGIC)
client env: source $POP_DEVNET_DIR/env.sh
EOF
