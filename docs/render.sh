#!/usr/bin/env sh
# Regenerates the architecture images in docs/images from the CALM model.
#
#   1. validates docs/calm/oa-scanner.architecture.json (validate.sh: checks
#      and the CALM CLI; CALM_CLI=container|local|0)
#   2. generates the CALM-derived PlantUML sources in docs/diagrams
#   3. renders every docs/diagrams/*.puml to SVG and PNG in docs/images
#
# PlantUML runs in a container by default (PLANTUML_IMAGE, CONTAINER_ENGINE).
# PLANTUML=local uses `plantuml` from the PATH, or PLANTUML_JAR with java.
set -eu

DOCS=$(cd "$(dirname "$0")" && pwd)
ARCH="$DOCS/calm/oa-scanner.architecture.json"
PLANTUML=${PLANTUML:-container}
PLANTUML_IMAGE=${PLANTUML_IMAGE:-ghcr.io/plantuml/plantuml:1.2026.10}
CONTAINER_ENGINE=${CONTAINER_ENGINE:-docker}

"$DOCS/validate.sh"

python3 "$DOCS/tools/calm2plantuml.py" "$ARCH" "$DOCS/diagrams"

mkdir -p "$DOCS/images"
case "$PLANTUML" in
container)
	# docs/ is mounted at /docs; files are written as the calling user.
	set -- "$CONTAINER_ENGINE" run --rm --network none \
		--user "$(id -u):$(id -g)" -e PLANTUML_LIMIT_SIZE=16384 \
		-v "$DOCS:/docs" -w /docs \
		"$PLANTUML_IMAGE"
	SRC=/docs/diagrams OUT=/docs/images
	;;
local)
	if command -v plantuml >/dev/null 2>&1; then
		set -- plantuml
	elif [ -n "${PLANTUML_JAR:-}" ]; then
		set -- java -Djava.awt.headless=true -DPLANTUML_LIMIT_SIZE=16384 -jar "$PLANTUML_JAR"
	else
		echo "PlantUML not found: install it (brew install plantuml) or set PLANTUML_JAR" >&2
		exit 1
	fi
	SRC=$DOCS/diagrams OUT=$DOCS/images
	;;
*)
	echo "PLANTUML must be 'container' or 'local', not '$PLANTUML'" >&2
	exit 1
	;;
esac

"$@" -tsvg -o "$OUT" "$SRC"
"$@" -tpng -o "$OUT" "$SRC"
ls -1 "$DOCS/images"
