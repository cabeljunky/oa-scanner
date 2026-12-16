#!/usr/bin/env sh
# Validates the CALM model (docs/calm/oa-scanner.architecture.json):
#
#   1. check_calm.py: references and enums (standard library only)
#   2. the FINOS CALM CLI (calm validate --strict): the CALM 1.0 JSON schemas
#      and every control config against its requirement schema in
#      calm/controls (resolved locally through calm/url-mapping.json)
#
# The CLI runs through calm-cli.sh: in a container by default,
# CALM_CLI=local uses npx on the host, CALM_CLI=0 skips it.
set -eu

TOOLING=$(cd "$(dirname "$0")" && pwd)
DOCS=$(dirname "$TOOLING")

python3 "$TOOLING/check_calm.py" "$DOCS/calm/oa-scanner.architecture.json"

if [ "${CALM_CLI:-container}" = 0 ]; then
	echo "CALM CLI validation skipped (CALM_CLI=0)"
	exit 0
fi
# Keep the CLI's exit status; only its file-loading log lines are hidden.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
status=0
"$TOOLING/calm-cli.sh" validate \
	-a oa-scanner.architecture.json -u url-mapping.json --strict -f pretty >"$log" 2>&1 || status=$?
grep -v 'file-system-document-loader' "$log" || true
exit "$status"
