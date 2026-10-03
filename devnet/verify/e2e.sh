#!/usr/bin/env bash
# End-to-end verification of the devnet; see verify/e2e.py for the list of checks.
#
#   verify/e2e.sh [--no-reset] [--keep-running]
#
# Default: ./reset.sh (fresh chain), run all checks, ./stop.sh. Raw outputs go to
# logs/verify-<UTC timestamp>/; VERIFIED.md quotes them.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=../env.sh
. "$here/../env.sh"
exec python3 "$here/e2e.py" "$@"
