#!/usr/bin/env bash
# End-to-end demo over a fictitious project. Reads files only: it runs none
# of the commands it finds and makes no network call (no -resolve).
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=${BIN:-bin}
OUT=$(mktemp)
# The fixtures are stored with an .example suffix so that no agent opening
# this repository loads them as real instructions. Materialise them in a
# temporary directory with their real names.
PROJ=$(mktemp -d)
trap 'rm -rf "$OUT" "$PROJ"' EXIT
cp -R examples/project/. "$PROJ"
find "$PROJ" -name '*.example' -exec sh -c 'mv "$1" "${1%.example}"' _ {} \;

"$BIN/skill-refs-check" -list "$PROJ"
echo
"$BIN/skill-refs-check" -dataset examples/dataset.csv "$PROJ" | tee "$OUT"

grep -q "high .*wrong-scope .*@anthropic/pdf-skill-helper" "$OUT"
grep -q "high .*local-name .*acmeflow-internal" "$OUT"
grep -q "high .*placeholder-owner .*OWNER/REPO" "$OUT"
grep -q "high .*listed .*fictitious-pdf-utilz" "$OUT"
grep -q "high .*listed .*fictitious-renamed-user/cli" "$OUT"
grep -q "medium .*binary-name .*tsgo" "$OUT"
grep -q "medium .*pipe-to-shell .*fictitious-renamed-user/cli" "$OUT"
grep -q "low .*listed .*fictitious-mcp-pdf" "$OUT"
if grep -q "your-package" "$OUT"; then echo "placeholders must be ignored"; exit 1; fi
if grep -q "reportlab" "$OUT"; then echo "pinned, unlisted package should not be flagged"; exit 1; fi

set +e
"$BIN/skill-refs-check" -ci "$PROJ" >/dev/null
code=$?
set -e
if [ "$code" != 2 ]; then echo "expected exit 2 in -ci mode, got $code"; exit 1; fi

echo
echo "demo OK: wrong scope, local name, placeholder owner, listed names and pipe-to-shell flagged; -ci exits 2"
