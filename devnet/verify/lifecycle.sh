#!/usr/bin/env bash
# Lifecycle regression tests (review findings of 2026-10-02); see verify/lifecycle.py.
#
#   verify/lifecycle.sh
#
# The devnet must be stopped; it is started three times (about 3 minutes) and left stopped.
# Output in logs/lifecycle-<UTC timestamp>/.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=../env.sh
. "$here/../env.sh"
exec python3 "$here/lifecycle.py" "$@"
