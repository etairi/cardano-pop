#!/usr/bin/env bash
# Stop the devnet: kill the whole process tree (yaci-cli, cardano-node, cardano-submit-api,
# Ogmios, Kupo, Yaci Store, Yano, the `sh` wrappers and `tee`) and delete yaci-cli's pid files.
#
# Killing yaci-cli alone is not enough: its children are re-parented to launchd and keep running.
# The pid files must go because yaci-cli force-kills every PID listed in $YACI_CLI_HOME/pids at
# its next start, and after a reboot or crash those PIDs may belong to unrelated processes.
# Which processes belong to the devnet is decided by procs.py (process group of the session that
# start.sh created, plus long-running component programs and their descendants; client tools such
# as cardano-cli are never touched).
# Before stopping, the node tip is saved to .home/run/last-stop.json (best effort, lib.sh
# record_tip) so that `./start.sh --resume` can check the stability window.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/lib.sh"

lifecycle_lock
running="$(devnet_pids | paste -sd' ' -)"
if [ -z "$running" ]; then
  remove_stale_state
  log "devnet is not running (stale pid files removed)"
  exit 0
fi

record_tip

if stop_processes; then
  log "devnet stopped"
else
  die "some processes survived SIGKILL (or a process scan failed)"
fi
