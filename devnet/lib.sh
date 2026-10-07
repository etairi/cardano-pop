# shellcheck shell=bash
# Shared helpers for the devnet scripts. Sourced by install.sh, start.sh, stop.sh, reset.sh,
# status.sh, topup.sh and verify/install_download_test.sh; not meant to be sourced by users (use
# env.sh for that). Written for /bin/bash 3.2 (macOS) and run with bash 5 on Linux: no associative
# arrays, no mapfile, no ${x,,}, no {fd}> redirections; only the ps, lsof, sed, find, paste and date
# options that BSD and GNU/procps share.
#
# File descriptor 9 is reserved for the lifecycle lock (lifecycle_lock below).

set -euo pipefail

# shellcheck source=env.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/env.sh"

POP_HOME_REAL="$POP_DEVNET_DIR/.home"          # real YACI_CLI_HOME (behind $POP_YDK_LINK)
POP_USER_HOME="$POP_DEVNET_DIR/.userhome"      # HOME for the devnet process tree (isolation)
POP_LOG_DIR="$POP_DEVNET_DIR/logs"
POP_RUN_DIR="$POP_HOME_REAL/run"               # small state files written by these scripts
POP_PGID_FILE="$POP_RUN_DIR/devnet.pgid"       # process group of the running devnet (procs.py)
POP_CONFIG_DIR="$POP_DEVNET_DIR/config"
POP_OVERRIDES="$POP_CONFIG_DIR/devnet.properties"
YACI_DEVKIT_VERSION="0.12.0-beta5"

# --- platform ------------------------------------------------------------------------------------
# The npm package ships yaci-cli for two platforms only (its launcher start.mjs maps darwin to
# @bloxbean/yaci-devkit-macos-arm64 and linux to @bloxbean/yaci-devkit-linux-x64), so the devnet
# runs natively on exactly these:
#   macos-arm64  macOS on Apple silicon (the DevKit's cardano-node for macOS is an x86_64 build,
#                run by Rosetta 2);
#   linux-x64    Linux on x86_64 with glibc >= POP_MIN_GLIBC (yaci-cli, Yaci Store and Yano are
#                glibc builds).
# Every other platform (Linux arm64, Intel macOS, Windows) runs it in the linux/amd64 Docker image
# (Dockerfile; docs/GETTING-STARTED.md, "Docker"). Same component versions on both platforms; only the builds
# differ (config/devnet.properties).
# objdump -T of the linux-x64 builds: yaci-cli 0.12.0-beta5, Yaci Store 2.0.1 (n2c) and Yano
# 0.1.0-pre6 need GLIBC_2.34; cardano-node 11.0.1, Ogmios 7.0.0 and Kupo 2.12.0 are static.
POP_MIN_GLIBC="2.34"
detect_platform() {
  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) echo macos-arm64 ;;
    Linux/x86_64) echo linux-x64 ;;
    *) echo unsupported ;;
  esac
}
POP_PLATFORM="$(detect_platform)"
YACI_PKG_DIR="$POP_DEVNET_DIR/node_modules/@bloxbean/yaci-devkit-$POP_PLATFORM"
YACI_CLI_BIN="$YACI_PKG_DIR/yaci-cli"
YACI_PKG_CONFIG="$YACI_PKG_DIR/config"

# Marker lines printed by yaci-cli 0.12.0-beta5 (see README "Startup sequence").
MARK_STORE_SYNCED="Yaci Store synced to chain tip"
MARK_STORE_STOPPING="Trying to stop yaci-store"
MARK_STORE_STARTED="Yaci Store Started"
# Printed when Yaci Store takes longer to start than yaci-cli waits (about 60 s; seen on Linux under
# emulation with every core busy). yaci-cli then goes on, prints MARK_STORE_STARTED once the store
# is up, and never prints MARK_STORE_SYNCED.
MARK_STORE_GAVE_UP="Waited too long. Could not start Yaci Store"

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

require_platform() {
  [ "$POP_PLATFORM" != unsupported ] && return 0
  local found note=""
  found="$(uname -s) $(uname -m)"
  if [ "$found" = "Darwin x86_64" ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
    note=" (this shell runs under Rosetta on Apple silicon: run the script from a native arm64 shell)"
  fi
  die "the devnet runs natively only on macOS arm64 (Apple silicon) and Linux x86_64 (glibc >= $POP_MIN_GLIBC); found $found$note.
  On other platforms (Linux arm64, Intel macOS, Windows) use the linux/amd64 Docker image: see the
  Dockerfile and docs/GETTING-STARTED.md, section \"Docker\" (on Windows, WSL2 with an x86_64 Linux distribution
  may also work as Linux x86_64, untested)."
}

# Platform prerequisites of install.sh: Rosetta 2 on macOS (cardano-node is an x86_64 build there),
# glibc >= POP_MIN_GLIBC on Linux (the DevKit's native programs are glibc builds; musl systems such
# as Alpine cannot run them).
require_platform_prereqs() {
  require_platform
  case "$POP_PLATFORM" in
    macos-arm64)
      arch -x86_64 /usr/bin/true 2>/dev/null ||
        die "Rosetta 2 is required (cardano-node is an x86_64 build): softwareupdate --install-rosetta" ;;
    linux-x64)
      local glibc maj min
      glibc="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{ print $2 }')"
      [ -n "$glibc" ] || die "glibc is required (yaci-cli, Yaci Store and Yano are glibc builds); getconf GNU_LIBC_VERSION found none (musl?)"
      maj="${glibc%%.*}" min="${glibc#*.}"
      min="${min%%.*}"
      case "$maj.$min" in [0-9]*.[0-9]*) ;; *) maj=0 min=0 ;; esac
      case "$maj$min" in *[!0-9]*) maj=0 min=0 ;; esac
      if [ "$((10#$maj * 1000 + 10#$min))" -lt "$((10#${POP_MIN_GLIBC%%.*} * 1000 + 10#${POP_MIN_GLIBC#*.}))" ]; then
        die "glibc $glibc found: yaci-cli $YACI_DEVKIT_VERSION needs glibc >= $POP_MIN_GLIBC (e.g. Ubuntu 22.04 or later, Debian 12 or later)"
      fi ;;
  esac
}

# True if $1 is a positive decimal integer with at most $2 significant digits (default 9). Leading
# zeros are allowed; normalise with $((10#$1)). The digit bound keeps later arithmetic in 64 bits.
is_positive_int() {
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  local v="${1#"${1%%[!0]*}"}"
  [ -n "$v" ] && [ "${#v}" -le "${2:-9}" ]
}

# Create or validate the short symlink $POP_YDK_LINK -> $POP_HOME_REAL.
ensure_link() {
  mkdir -p "$POP_HOME_REAL"
  if [ -L "$POP_YDK_LINK" ]; then
    local have want
    have="$(cd "$POP_YDK_LINK" 2>/dev/null && pwd -P || true)"
    want="$(cd "$POP_HOME_REAL" && pwd -P)"
    [ "$have" = "$want" ] || die "$POP_YDK_LINK points to '$(readlink "$POP_YDK_LINK")', not $POP_HOME_REAL.
  Another checkout or a stale link owns it. Remove it (rm $POP_YDK_LINK) or export POP_YDK_LINK=<short path>."
  elif [ -e "$POP_YDK_LINK" ]; then
    die "$POP_YDK_LINK exists and is not a symlink"
  else
    ln -s "$POP_HOME_REAL" "$POP_YDK_LINK"
    log "created symlink $POP_YDK_LINK -> $POP_HOME_REAL"
  fi
  # sun_path is 104 bytes on macOS (108 on Linux), including the terminating NUL.
  [ "${#CARDANO_NODE_SOCKET_PATH}" -le 103 ] ||
    die "socket path too long (${#CARDANO_NODE_SOCKET_PATH} > 103): $CARDANO_NODE_SOCKET_PATH"
}

# --- lifecycle lock ------------------------------------------------------------------------------
# start.sh, stop.sh, reset.sh, install.sh and verify/install_download_test.sh change the devnet's
# state and are serialised across shells and agents by an exclusive flock(2) on
# .home/run/lifecycle.lock, held through file descriptor 9 for the life of the script. The kernel
# releases it when the script exits or dies, so no stale lock can remain. A script started by the
# holder (reset.sh runs stop.sh and execs start.sh) inherits fd 9, i.e. the same open file
# description, and gets the lock at once. Long-running children must not inherit fd 9, or they
# would keep the lock: yaci_cli_exec closes it. Waits up to $POP_LOCK_WAIT seconds (default 600;
# 0 = fail at once), reporting the holder every 15 s. status.sh and topup.sh take no lock.
lifecycle_lock() {
  local f="$POP_RUN_DIR/lifecycle.lock" inherited=1
  mkdir -p "$POP_RUN_DIR"
  if ! python3 -I -c 'import os, sys
try:
    a, b = os.fstat(9), os.stat(sys.argv[1])
except OSError:
    sys.exit(1)
sys.exit(0 if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) else 1)' "$f"; then
    inherited=0
    exec 9>>"$f"
  fi
  python3 -I - "$f" "${POP_LOCK_WAIT:-600}" "$inherited" "$$" "$(basename "$0")" <<'PY' || exit 1
import fcntl, os, sys, time

path, wait_s, inherited, pid, me = sys.argv[1], float(sys.argv[2]), sys.argv[3] == "1", sys.argv[4], sys.argv[5]
stamp = lambda: time.strftime("%H:%M:%SZ", time.gmtime())


def holder():
    try:
        with open(path) as f:
            return f.read().strip() or "a command that is just starting"
    except OSError:
        return "unknown"


t0 = note = time.monotonic()
while True:
    try:
        fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except BlockingIOError:
        now = time.monotonic()
        if now - t0 >= wait_s:
            print(f"[{stamp()}] ERROR: another devnet lifecycle command is still running after {wait_s:.0f} s: "
                  f"{holder()} (lock {path}; POP_LOCK_WAIT sets the wait)", file=sys.stderr)
            sys.exit(1)
        if now >= note:
            print(f"[{stamp()}] waiting for the devnet lifecycle lock, held by {holder()}", file=sys.stderr)
            note = now + 15
        time.sleep(0.2)
if not inherited:  # informational, for waiters and status.sh
    os.ftruncate(9, 0)
    os.write(9, f"pid {pid} ({me}) since {stamp()}\n".encode())
PY
}

# Print the holder of the lifecycle lock if another command holds it; print nothing if it is free.
lifecycle_lock_holder() {
  local f="$POP_RUN_DIR/lifecycle.lock"
  [ -f "$f" ] || return 0
  python3 -I - "$f" <<'PY' 2>/dev/null || true
import fcntl, os, sys

fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
except BlockingIOError:
    print(os.read(fd, 4096).decode(errors="replace").strip() or "unknown")
PY
}

# --- yaci-cli ------------------------------------------------------------------------------------
# Python: start a new session (setsid: new process group, no controlling terminal), record its
# process-group id atomically in argv[1], restore SIGPIPE/SIGXFSZ to their defaults (Python ignores
# them and exec would pass that on), then exec argv[2:]. setsid fails only for a process-group
# leader, which a background job of a non-interactive script never is.
SETSID_EXEC_PY='import os, signal, sys
os.setsid()
for name in ("SIGPIPE", "SIGXFSZ"):
    if hasattr(signal, name):
        signal.signal(getattr(signal, name), signal.SIG_DFL)
tmp = sys.argv[1] + ".tmp"
with open(tmp, "w") as f:
    f.write("%d\n" % os.getpgrp())
os.replace(tmp, sys.argv[1])
os.execvp(sys.argv[2], sys.argv[2:])'

# yaci_cli_exec [--new-session] <yaci-cli arguments...>
# Replace the current (sub)shell by yaci-cli, run exactly as the npm wrapper start.mjs would, but
# without start.mjs (which records and later kills a PID in ~/.yaci-cli/yaci-cli.pid). Our overrides
# are imported last, so they win.
#
# --new-session: run yaci-cli in a new session and record its process group in $POP_PGID_FILE
# (start.sh). Terminal signals (Ctrl-C = SIGINT to the foreground process group, hangup) then never
# reach the devnet, and procs.py identifies the devnet by that group. install.sh's download stays
# in the caller's group, so an interrupted install takes it down too.
#
# The environment is rebuilt from scratch (env -i). yaci-cli is a Spring Boot application and
# binds environment variables to properties (relaxed binding: OGMIOS_URL -> ogmios.url), so
# env.sh's client variables OGMIOS_URL, KUPO_URL and YACI_STORE_URL would silently become
# yaci-cli's download-URL overrides (observed: "Downloading ogmios from http://localhost:1337").
# HOME points to .userhome so nothing in the devnet process tree writes to the real home.
# The working directory is the yaci home (yaci-cli writes yaci-cli.history there).
yaci_cli_exec() {
  local imports new_session=0
  if [ "${1:-}" = "--new-session" ]; then new_session=1; shift; fi
  imports="optional:file:$YACI_PKG_CONFIG/application.properties"
  imports="$imports,optional:file:$YACI_PKG_CONFIG/download.properties"
  imports="$imports,optional:file:$YACI_PKG_CONFIG/node.properties"
  imports="$imports,file:$POP_OVERRIDES"
  local cmd=(env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$POP_USER_HOME" YACI_CLI_HOME="$YACI_CLI_HOME"
    LANG="${LANG:-en_US.UTF-8}" USER="${USER:-}" LOGNAME="${LOGNAME:-}" TMPDIR="${TMPDIR:-/tmp}" TERM=dumb
    "$YACI_CLI_BIN" "-Dspring.config.import=$imports" "-Dyaci.cli.plutus-costmodels-path=$YACI_PKG_CONFIG")
  exec 9>&-   # the devnet must never hold the lifecycle lock
  mkdir -p "$POP_USER_HOME"
  cd "$YACI_CLI_HOME"
  if [ "$new_session" -eq 1 ]; then
    exec python3 -I -c "$SETSID_EXEC_PY" "$POP_PGID_FILE" "${cmd[@]}" "$@"
  fi
  exec "${cmd[@]}" "$@"
}

# yaci-cli `download -c <components...>` into $YACI_CLI_HOME, output to the log file $1.
# A non-interactive yaci-cli does not exit after its command (the admin web server on port 10000
# keeps it alive), so wait for the printed result line ("true"/"false"), then terminate it.
# The result is "true" even when a download failed, so callers must check the files afterwards.
yaci_cli_download() {
  local logf="$1" pid t0 result=""
  shift
  ( yaci_cli_exec download -c "$@" ) </dev/null >"$logf" 2>&1 &
  pid=$!
  # yaci-cli outlived a SIGINT in the review's start test; never leave it behind (it binds port 10000).
  trap 'kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; exit 130' INT
  trap 'kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; exit 143' TERM
  t0="$(date +%s)"
  while :; do
    result="$(sed -e 's/\x1b\[[0-9;]*m//g' "$logf" 2>/dev/null | tr -d '\r' |
      grep -E '^(true|false)[[:space:]]*$' | tail -1 | tr -d '[:space:]' || true)"
    [ -n "$result" ] && break
    kill -0 "$pid" 2>/dev/null || break
    if [ $(( $(date +%s) - t0 )) -gt 3600 ]; then log "download: no result after 3600 s"; break; fi
    sleep 2
  done
  kill "$pid" 2>/dev/null || true
  local i=0
  while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 15 ]; do sleep 1; i=$((i + 1)); done
  kill -9 "$pid" 2>/dev/null || true
  trap - INT TERM
  log "yaci-cli download -c $* finished after $(( $(date +%s) - t0 ))s (printed result: ${result:-none})"
  [ "$result" = "true" ]
}

# --- devnet processes ------------------------------------------------------------------------------
# procs.py decides which processes belong to the devnet: the recorded process group of the session
# start.sh created, this checkout's yaci-cli, component programs recognised by executable path,
# first argument and a working directory inside the yaci home (never cardano-cli or other client
# calls), and their descendants. See its docstring.
devnet_procs() {
  python3 -I "$POP_DEVNET_DIR/procs.py" --home "$POP_HOME_REAL" --link "$POP_YDK_LINK" \
    --yaci-cli "$YACI_CLI_BIN" --pgid-file "$POP_PGID_FILE" "$@"
}

# PIDs of every devnet process, one per line, ascending. The caller and its ancestors are never
# listed. Returns non-zero (instead of printing nothing) if the scan fails, so callers that check
# the status, or assign it at top level under `set -e`, fail closed.
devnet_pids() { devnet_procs pids; }

devnet_running() {
  local pids
  pids="$(devnet_pids)" || die "cannot scan processes (procs.py failed)"
  [ -n "$pids" ]
}

# yaci-cli force-kills every PID listed in $YACI_CLI_HOME/pids/*.pid when it starts, and the group
# recorded in devnet.pgid can be recycled the same way: after a crash or reboot those numbers may
# belong to unrelated processes. Delete both whenever nothing runs.
remove_stale_state() {
  if [ -d "$POP_HOME_REAL/pids" ]; then
    find "$POP_HOME_REAL/pids" -name '*.pid' -type f -delete
  fi
  rm -f "$POP_PGID_FILE" "$POP_PGID_FILE.tmp"
}

# beta5 extracts the Ogmios v7 zip into components/ogmios/v<version>/{bin,share} and does not make
# the binary executable, while yaci-cli expects components/ogmios/bin/ogmios. Move the nested
# folder's content up one level and chmod +x. $1 = yaci home (default: this checkout's .home).
fix_ogmios_layout() {
  local og="${1:-$POP_HOME_REAL}/components/ogmios" nested top entry
  [ -d "$og" ] || return 0
  if [ ! -e "$og/bin/ogmios" ]; then
    nested="$(find "$og" -mindepth 3 -maxdepth 3 -type f -path '*/bin/ogmios' | head -1)"
    if [ -n "$nested" ]; then
      top="$(dirname "$(dirname "$nested")")"
      log "ogmios: flattening $(basename "$top")/ (beta5 does not flatten the v7 archive)"
      for entry in "$top"/*; do mv "$entry" "$og/"; done
      rmdir "$top"
    fi
  fi
  if [ -e "$og/bin/ogmios" ]; then chmod +x "$og/bin/ogmios"; fi
  return 0
}

components_installed() {
  [ -x "$YACI_CLI_BIN" ] &&
    [ -x "$POP_HOME_REAL/cardano-node/bin/cardano-node" ] &&
    [ -x "$POP_HOME_REAL/cardano-node/bin/cardano-cli" ] &&
    [ -x "$POP_HOME_REAL/cardano-node/bin/cardano-submit-api" ] &&
    [ -x "$POP_HOME_REAL/components/ogmios/bin/ogmios" ] &&
    [ -x "$POP_HOME_REAL/components/kupo/bin/kupo" ] &&
    [ -x "$POP_HOME_REAL/components/store/yaci-store-n2c" ] &&
    [ -x "$POP_HOME_REAL/components/yano/yano" ]
}

http_get() { curl -fsS --max-time 5 "$@"; }

# Print one JSON object with the cardano-cli view of the tip, or fail.
node_tip() { "$CARDANO_CLI" query tip --testnet-magic "$TESTNET_MAGIC" 2>/dev/null; }

# Save the node tip to .home/run/last-stop.json for `start.sh --resume`. Best effort: never fails,
# so it can never prevent a stop. The file is written to a temporary name and renamed, so it is
# either complete or absent; an older file is removed first because it would describe the wrong
# moment. A node that answers without slot/block/hash (still at genesis: the review observed
# {"epoch":0,"era":"Conway","slotInEpoch":0,"slotsToEpochEnd":300,"syncProgress":"61.89"}) leaves
# no file.
record_tip() {
  local f="$POP_RUN_DIR/last-stop.json" tip
  mkdir -p "$POP_RUN_DIR"
  rm -f "$f" "$f.tmp"
  if ! tip="$(node_tip)"; then
    log "node not answering; tip not recorded"
    return 0
  fi
  if printf '%s' "$tip" | python3 -I -c '
import json, sys, time
t = json.load(sys.stdin)
if not (isinstance(t.get("slot"), int) and isinstance(t.get("block"), int)
        and isinstance(t.get("epoch"), int) and isinstance(t.get("hash"), str)):
    sys.exit(3)
json.dump({"stoppedAtPosixMs": time.time_ns() // 1_000_000, "slot": t["slot"], "block": t["block"],
           "epoch": t["epoch"], "hash": t["hash"]}, sys.stdout)' >"$f.tmp" 2>/dev/null && mv -f "$f.tmp" "$f"; then
    log "tip at stop: $(cat "$f")"
  else
    rm -f "$f.tmp"
    log "tip not recorded: the node answered without slot/block/hash: $(printf '%s' "$tip" | tr -d '\n' | cut -c1-200)"
  fi
  return 0
}

# Compare the tip saved by stop.sh with the wall clock and print one line. Returns 0 if the chain
# can still be resumed (gap below the stability window 3k/f), 1 if not, 2 if there is no usable
# record: last-stop.json or the genesis missing, empty or unparsable.
stability_window() {
  python3 -I - "$POP_RUN_DIR/last-stop.json" "$SHELLEY_GENESIS" <<'PY'
import json, math, sys, time
from datetime import datetime

try:
    with open(sys.argv[1]) as f:
        slot = int(json.load(f)["slot"])
except Exception as e:  # noqa: BLE001 - missing, empty, truncated or foreign file
    print(f"no usable tip record ({type(e).__name__} reading {sys.argv[1]})")
    sys.exit(2)
try:
    with open(sys.argv[2]) as f:
        g = json.load(f)
    start_ms = int(datetime.fromisoformat(g["systemStart"].replace("Z", "+00:00")).timestamp() * 1000)
    slot_ms = int(round(float(g["slotLength"]) * 1000))
    window = math.ceil(3 * g["securityParam"] / g["activeSlotsCoeff"])
except Exception as e:  # noqa: BLE001
    print(f"no usable genesis ({type(e).__name__} reading {sys.argv[2]})")
    sys.exit(2)
now_slot = (time.time_ns() // 1_000_000 - start_ms) // slot_ms
gap = now_slot - slot
left_s = (window - gap) * slot_ms // 1000
print(f"last tip slot {slot}, wall-clock slot {now_slot}, gap {gap} slots, stability window 3k/f = {window} "
      f"slots: " + (f"{left_s} s left to resume" if gap < window else "expired (the chain would stay frozen)"))
sys.exit(0 if gap < window else 1)
PY
}

# Health probe of the whole stack. Prints one line per component; returns 0 iff all are healthy:
# node synced, Ogmios connected and synced, Kupo connected and within 5 slots of the node, Yaci
# Store within 3 blocks of the node.
health_check() {
  local tip ogmios kupo store
  tip="$(node_tip || true)"
  ogmios="$(http_get "$OGMIOS_URL/health" 2>/dev/null || true)"
  kupo="$(http_get -H 'Accept: application/json' "$KUPO_URL/health" 2>/dev/null || true)"
  store="$(http_get "$YACI_STORE_URL/blocks/latest" 2>/dev/null || true)"
  TIP="$tip" OGMIOS="$ogmios" KUPO="$kupo" STORE="$store" python3 - <<'PY'
import json, os, sys

def load(name):
    try:
        return json.loads(os.environ[name])
    except Exception:
        return None

tip, og, ku, st = load("TIP"), load("OGMIOS"), load("KUPO"), load("STORE")
ok = True
if tip and tip.get("syncProgress") == "100.00":
    print(f"node    ok   epoch={tip['epoch']} slot={tip['slot']} block={tip['block']} era={tip['era']}")
else:
    ok = False
    print(f"node    FAIL {tip!r}"[:200])
if og and og.get("connectionStatus") == "connected" and float(og.get("networkSynchronization", 0)) >= 0.999:
    print(f"ogmios  ok   version={og.get('version')} sync={og.get('networkSynchronization')}")
else:
    ok = False
    print(f"ogmios  FAIL {og!r}"[:200])
node_slot = tip.get("slot") if tip else None
if ku and ku.get("connection_status") == "connected" and node_slot is not None \
        and ku.get("most_recent_checkpoint") is not None \
        and node_slot - int(ku["most_recent_checkpoint"]) <= 5:
    print(f"kupo    ok   version={ku.get('version')} checkpoint={ku.get('most_recent_checkpoint')}")
else:
    ok = False
    print(f"kupo    FAIL {ku!r}"[:200])
if st and tip and tip.get("block") is not None and tip["block"] - int(st.get("height", -10**9)) <= 3:
    print(f"store   ok   height={st.get('height')} slot={st.get('slot')} epoch={st.get('epoch')}")
else:
    ok = False
    print(f"store   FAIL {st!r}"[:200])
sys.exit(0 if ok else 1)
PY
}

# Number of lines in $1 matching the fixed string $2 (0 if the file is missing).
count_lines() { if [ -f "$1" ]; then grep -cF -- "$2" "$1" || true; else echo 0; fi; }

# Line number of the last line in $1 containing the fixed string $2 (0 if none).
last_line_no() {
  local n=""
  if [ -f "$1" ]; then
    n="$({ grep -nF -- "$2" "$1" || true; } | tail -1 | cut -d: -f1)"
  fi
  echo "${n:-0}"
}

# Wait until yaci-cli finished its startup sequence and every component is healthy for three
# consecutive probes (2 s apart). The research log of an earlier session shows Yaci Store being
# stopped and restarted after its first sync (not seen in normal starts here), so a store stop
# seen in the log must be followed by a new "Yaci Store Started" line before the stack is ready.
# The end of the startup sequence is MARK_STORE_SYNCED, or, when yaci-cli gave up waiting for a
# slow Yaci Store (MARK_STORE_GAVE_UP), a later MARK_STORE_STARTED; in both cases the health probe
# decides (it requires Yaci Store within 3 blocks of the node).
wait_ready() {
  local logfile="$1" timeout="${2:-300}" start now streak=0 stop_at started_at gave_up_at last_report=0 noted=0
  start="$(date +%s)"
  while :; do
    now="$(date +%s)"
    [ $((now - start)) -le "$timeout" ] || { log "timeout after ${timeout}s waiting for the devnet"; return 1; }
    devnet_running || { log "devnet processes exited during startup"; return 1; }
    stop_at="$(last_line_no "$logfile" "$MARK_STORE_STOPPING")"
    started_at="$(last_line_no "$logfile" "$MARK_STORE_STARTED")"
    gave_up_at="$(last_line_no "$logfile" "$MARK_STORE_GAVE_UP")"
    if [ "$gave_up_at" -gt 0 ] && [ "$started_at" -gt "$gave_up_at" ] && [ "$noted" -eq 0 ]; then
      log "yaci-cli stopped waiting for Yaci Store, which started later; readiness from the health probes"
      noted=1
    fi
    if [ "$(count_lines "$logfile" "$MARK_STORE_SYNCED")" -gt 0 ] ||
       { [ "$gave_up_at" -gt 0 ] && [ "$started_at" -gt "$gave_up_at" ]; }; then
      if [ "$stop_at" -eq 0 ] || [ "$started_at" -gt "$stop_at" ]; then
        if health_check >/dev/null 2>&1; then
          streak=$((streak + 1))
          [ "$streak" -lt 3 ] || return 0
        else
          streak=0
        fi
      fi
    fi
    if [ $((now - last_report)) -ge 15 ]; then
      log "waiting... ($((now - start))s) last log line: $(tail -1 "$logfile" 2>/dev/null | sed -e 's/\x1b\[[0-9;]*m//g' | cut -c1-120)"
      last_report="$now"
    fi
    sleep 2
  done
}

# Wait until health_check passes three consecutive times (2 s apart); no log markers involved.
wait_healthy() {
  local timeout="${1:-300}" start streak=0
  start="$(date +%s)"
  while [ $(( $(date +%s) - start )) -le "$timeout" ]; do
    if health_check >/dev/null 2>&1; then
      streak=$((streak + 1))
      [ "$streak" -lt 3 ] || return 0
    else
      streak=0
    fi
    sleep 2
  done
  return 1
}

# Kill the whole devnet: SIGTERM twice (cardano-node shuts down cleanly on TERM), then SIGKILL.
# Each round signals every listed process and also the recorded process group (kill -- -PGID), so a
# process forked between the scan and the kill is caught too; never the caller's own group.
# Removes the stale pid/group records afterwards. Returns non-zero if anything survives or a process
# scan fails (checked explicitly: callers run this in an `if`, where `set -e` does not apply).
stop_processes() {
  local sig pids pgid own i
  own="$(ps -o pgid= -p $$ | tr -d ' ')"
  for sig in TERM TERM KILL; do
    pids="$(devnet_pids)" || { log "process scan failed"; return 1; }
    [ -n "$pids" ] || break
    pids="$(printf '%s\n' "$pids" | paste -sd' ' -)"
    pgid="$(devnet_procs pgid)" || pgid=""
    [ "$pgid" != "$own" ] || pgid=""
    log "kill -$sig $pids${pgid:+ (and process group $pgid)}"
    # shellcheck disable=SC2086
    kill -"$sig" $pids 2>/dev/null || true
    if [ -n "$pgid" ]; then kill -"$sig" -- "-$pgid" 2>/dev/null || true; fi
    i=0
    while [ "$i" -lt 10 ]; do
      sleep 1
      i=$((i + 1))
      pids="$(devnet_pids)" || { log "process scan failed"; return 1; }
      [ -n "$pids" ] || break
    done
  done
  pids="$(devnet_pids)" || { log "process scan failed"; return 1; }
  if [ -n "$pids" ]; then
    pids="$(printf '%s\n' "$pids" | paste -sd, -)"
    log "still running: $pids"
    ps -o pid,ppid,pgid,command -p "$pids" >&2 || true
    return 1
  fi
  remove_stale_state
  return 0
}
