#!/usr/bin/env sh
# Validates the CALM model (docs/calm/oa-scanner.architecture.json):
#
#   1. tools/check_calm.py: references and enums (standard library only)
#   2. the FINOS CALM CLI (@finos/calm-cli validate --strict): the CALM 1.0
#      JSON schemas and every control config against its requirement schema
#      in calm/controls (resolved locally through calm/url-mapping.json)
#
# The CALM CLI runs in a Node container by default (NODE_IMAGE,
# CONTAINER_ENGINE). CALM_CLI=local uses npx on the host; CALM_CLI=0 skips it.
set -eu

DOCS=$(cd "$(dirname "$0")" && pwd)
CALM_CLI=${CALM_CLI:-container}
CALM_CLI_VERSION=${CALM_CLI_VERSION:-1.76.0}
NODE_IMAGE=${NODE_IMAGE:-public.ecr.aws/docker/library/node:22-alpine}
CONTAINER_ENGINE=${CONTAINER_ENGINE:-docker}
VALIDATE="npx --yes @finos/calm-cli@$CALM_CLI_VERSION validate -a oa-scanner.architecture.json -u url-mapping.json --strict -f pretty"

python3 "$DOCS/tools/check_calm.py" "$DOCS/calm/oa-scanner.architecture.json"

case "$CALM_CLI" in
container)
	# Read-only mount; npm needs network access to fetch the CLI.
	"$CONTAINER_ENGINE" run --rm \
		--user "$(id -u):$(id -g)" -e HOME=/tmp -e npm_config_cache=/tmp/.npm \
		-e npm_config_update_notifier=false \
		-v "$DOCS/calm:/calm:ro" -w /calm \
		"$NODE_IMAGE" sh -c "$VALIDATE"
	;;
local)
	(cd "$DOCS/calm" && sh -c "$VALIDATE")
	;;
0) echo "CALM CLI validation skipped (CALM_CLI=0)" ;;
*)
	echo "CALM_CLI must be 'container', 'local' or 0, not '$CALM_CLI'" >&2
	exit 1
	;;
esac
