#!/usr/bin/env sh
# Generates the architecture documentation in docs/ from the CALM model:
#
#   1. validate.sh: checks and `calm validate --strict`
#   2. `calm docify --export-diagrams svg` with the default templates: the
#      architecture (docs/index.md), one page per node, relationship and flow
#      (docs/nodes, docs/relationships, docs/flows), each with its Mermaid
#      diagram rendered to an SVG in the _diagrams folder next to it
#   3. the same with templates/: the class diagram and the application flow
#      (docs/uml), kept by hand because CALM models architecture, not code
#   4. postprocess.py: moves the pages into docs/, fixes their paths and
#      makes the SVGs reproducible
#
# The CALM CLI runs through calm-cli.sh (CALM_CLI=container|local). With
# CALM_CLI=local, set CALM_BROWSER to a Chromium-based browser if docify does
# not find one.
set -eu

TOOLING=$(cd "$(dirname "$0")" && pwd)
DOCS=$(dirname "$TOOLING")
BUILD=$TOOLING/.build
CALM_CLI=${CALM_CLI:-container}

"$TOOLING/validate.sh"

case "$CALM_CLI" in
container) set -- --browser-path /usr/bin/chromium-browser ;;
*) if [ -n "${CALM_BROWSER:-}" ]; then set -- --browser-path "$CALM_BROWSER"; else set --; fi ;;
esac

rm -rf "$BUILD"
mkdir -p "$BUILD"
log=$BUILD/docify.log
trap 'rm -rf "$BUILD"' EXIT

# docify runs in docs/calm; paths are relative to it. Keep the CLI's exit
# status; its per-file log lines are hidden.
docify() {
	status=0
	"$TOOLING/calm-cli.sh" docify \
		-a oa-scanner.architecture.json -u url-mapping.json \
		--export-diagrams svg "$@" >"$log" 2>&1 || status=$?
	grep -E -e 'Exported|warn|error|ERROR|Error' "$log" || true
	if [ "$status" != 0 ]; then
		cat "$log" >&2
		echo "calm docify failed (exit $status)" >&2
		exit 1
	fi
}

docify -o ../tooling/.build/site "$@"
docify -o ../tooling/.build/uml -d ../tooling/templates/uml "$@"

python3 "$TOOLING/postprocess.py" "$BUILD" "$DOCS"
