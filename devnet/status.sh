#!/usr/bin/env bash
# Report the devnet state.
#
#   ./status.sh            processes, listening ports, component health, chain time, log path
#   ./status.sh --quiet    no output; exit code only
#
# Exit codes: 0 running and healthy, 1 not running, 2 running but some component unhealthy.
# "Running" means procs.py finds a devnet process (client tools such as cardano-cli do not count).

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/lib.sh"

quiet=0
[ "${1:-}" = "--quiet" ] && quiet=1

pids="$(devnet_pids | paste -sd, -)"   # one snapshot for the whole report
holder=""
[ "$quiet" -eq 1 ] || holder="$(lifecycle_lock_holder)"

if [ -z "$pids" ]; then
  if [ "$quiet" -eq 0 ]; then
    echo "devnet: STOPPED"
    [ -z "$holder" ] || echo "lifecycle command in progress: $holder"
    if [ -f "$SHELLEY_GENESIS" ]; then
      rc=0
      window="$(stability_window)" || rc=$?
      case "$rc" in
        0) echo "last stop: $(cat "$POP_RUN_DIR/last-stop.json")"
           echo "resume window: $window (./start.sh --resume)" ;;
        1) echo "last stop: $(cat "$POP_RUN_DIR/last-stop.json")"
           echo "resume window: $window (start fresh)" ;;
        *) echo "last stop: not recorded ($window)" ;;
      esac
    else
      echo "chain: none (./start.sh creates one)"
    fi
  fi
  exit 1
fi

healthy=0
if [ "$quiet" -eq 1 ]; then
  health_check >/dev/null 2>&1 || healthy=1
  [ "$healthy" -eq 0 ] && exit 0 || exit 2
fi

echo "devnet: RUNNING"
[ -z "$holder" ] || echo "lifecycle command in progress: $holder"
echo
ps -o pid,ppid,pgid,rss,etime,command -p "$pids" | cut -c1-150
echo
echo "listening TCP ports:"
# lsof exits 1 when one of the PIDs has no files to list (a zombie, i.e. a process that has exited
# but is not reaped yet: observed in a container whose PID 1 reaps nothing); still list the others.
{ lsof -nP -a -p "$pids" -iTCP -sTCP:LISTEN 2>/dev/null || true; } |
  awk 'NR > 1 { print "  " $9 "  " $1 " (pid " $2 ")" }' | sort -u
echo
echo "health:"
health_check | sed 's/^/  /' || healthy=1
echo
python3 "$POP_DEVNET_DIR/slot.py" summary || true
echo "admin status: $(curl -fsS --max-time 5 "$ADMIN_URL/local-cluster/api/admin/devnet/status" 2>/dev/null || echo unreachable)"
echo "yaci-cli log: $(cd "$POP_LOG_DIR" && pwd -P)/$(readlink "$POP_LOG_DIR/yaci-cli.log" 2>/dev/null || echo '?')"
[ "$healthy" -eq 0 ] && exit 0 || exit 2
