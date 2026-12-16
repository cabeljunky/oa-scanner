#!/usr/bin/env sh
# Runs the FINOS CALM CLI (`calm <args>`) for the docs scripts.
#
# CALM_CLI=container (default): in the image built from calm-cli.Containerfile
#   (tag CALM_IMAGE, built on first use; docker caches it). docs/ is mounted
#   at /docs and the CLI runs in /docs/calm as the calling user.
# CALM_CLI=local: `npx @finos/calm-cli` on the host, in docs/calm.
#
# Paths passed to the CLI are relative to docs/calm.
set -eu

TOOLING=$(cd "$(dirname "$0")" && pwd)
DOCS=$(dirname "$TOOLING")
CALM_CLI=${CALM_CLI:-container}
CALM_CLI_VERSION=${CALM_CLI_VERSION:-1.76.0}
NODE_IMAGE=${NODE_IMAGE:-public.ecr.aws/docker/library/node:22-alpine}
CONTAINER_ENGINE=${CONTAINER_ENGINE:-docker}
CALM_IMAGE=${CALM_IMAGE:-oa-scanner-calm-cli:$CALM_CLI_VERSION}

case "$CALM_CLI" in
container)
	"$CONTAINER_ENGINE" build --quiet \
		--build-arg "NODE_IMAGE=$NODE_IMAGE" \
		--build-arg "CALM_CLI_VERSION=$CALM_CLI_VERSION" \
		-t "$CALM_IMAGE" -f "$TOOLING/calm-cli.Containerfile" "$TOOLING" >/dev/null
	exec "$CONTAINER_ENGINE" run --rm \
		--user "$(id -u):$(id -g)" \
		-v "$DOCS:/docs" -w /docs/calm \
		"$CALM_IMAGE" "$@"
	;;
local)
	cd "$DOCS/calm"
	exec npx --yes "@finos/calm-cli@$CALM_CLI_VERSION" "$@"
	;;
*)
	echo "CALM_CLI must be 'container' or 'local', not '$CALM_CLI'" >&2
	exit 1
	;;
esac
