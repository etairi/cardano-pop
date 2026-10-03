#!/bin/sh
# Render <repo>/CIP-0179-updated.md to the standalone page <repo>/CIP-0179-updated.html.
# The inline styles (the blue marks) pass through as raw HTML. pandoc's default document CSS
# (kept with document-css=true, which --css would otherwise switch off) and cip.css are embedded.
# Syntax highlighting is off so that code inside inserted (blue) blocks keeps the inherited colour.
# Tested with pandoc 3.12.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
cd "$REPO"
pandoc CIP-0179-updated.md \
  --from gfm --to html5 --standalone --embed-resources \
  --syntax-highlighting=none \
  --variable document-css=true \
  --lua-filter "$HERE/cip-header.lua" \
  --css "$HERE/cip.css" \
  --metadata subtitle="Version 5 with the proof-of-personhood (PoP) amendment; changes in blue" \
  --output CIP-0179-updated.html
echo "wrote $REPO/CIP-0179-updated.html"
