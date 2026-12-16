# FINOS CALM CLI with Chromium, for `calm validate` and
# `calm docify --export-diagrams` (docs/tooling/validate.sh, generate.sh).
# Built locally by docs/tooling/calm-cli.sh; nothing is published.
#
# The base is the ECR copy of Docker's official node image, so a Docker Hub
# registry mirror is not involved.
ARG NODE_IMAGE=public.ecr.aws/docker/library/node:22-alpine
FROM ${NODE_IMAGE}

ARG CALM_CLI_VERSION=1.76.0
RUN apk add --no-cache chromium font-noto \
	&& npm install --global --no-fund --no-audit --no-update-notifier "@finos/calm-cli@${CALM_CLI_VERSION}" \
	&& npm cache clean --force

ENV HOME=/tmp \
	npm_config_update_notifier=false \
	CALM_BROWSER=/usr/bin/chromium-browser
USER node
ENTRYPOINT ["calm"]
