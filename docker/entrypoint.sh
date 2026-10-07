#!/usr/bin/env bash
# Entry point of the linux/amd64 Docker image (../Dockerfile; README.md, "Docker").
#
#   ui     (default) the web UI (demo/ui/server.py) on port 8765, listening on all of the
#          container's interfaces; publish it on the host's loopback only:
#            docker run --rm -it --platform linux/amd64 -p 127.0.0.1:8765:8765 cardano-pop
#          then open http://127.0.0.1:8765/ (the server refuses other Host headers).
#   demo   demo/run-demo.sh (a fresh devnet, the whole scenario, the self-check). If a directory
#          is mounted at /out, the run's outputs are copied there: run-<UTC>/ and the latest
#          report.{md,html,json}, transcript.log and costs.tsv, also when the run fails.
#   any other command runs as given, in the repository (for example: bash).
set -euo pipefail
cd "$(dirname "$(dirname "$(readlink -f "$0")")")"

copy_out() {
  local before="$1" run f
  [ -d /out ] || return 0
  if ! [ -w /out ]; then
    echo "entrypoint: /out is not writable by uid $(id -u); copy the outputs with docker cp instead" >&2
    return 0
  fi
  for run in demo/output/run-*; do
    [ -d "$run" ] || continue
    case " $before " in *" $run "*) continue ;; esac
    cp -R "$run" /out/
    echo "entrypoint: copied $run to /out/$(basename "$run")" >&2
  done
  for f in report.md report.html report.json transcript.log costs.tsv; do
    cp -f "demo/output/$f" /out/ 2>/dev/null || true
  done
}

case "${1:-ui}" in
  ui)
    if [ $# -gt 0 ]; then shift; fi
    export POP_UI_BIND="${POP_UI_BIND:-0.0.0.0}"
    exec python3 demo/ui/server.py "$@" ;;
  demo)
    shift
    before="$(echo demo/output/run-*)"
    rc=0
    demo/run-demo.sh "$@" || rc=$?
    copy_out "$before"
    exit "$rc" ;;
  *)
    exec "$@" ;;
esac
