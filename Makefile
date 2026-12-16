IMAGE ?= oa-scanner:test
CONTAINERFILE ?= Containerfile
BUILD_CONTEXT ?= .
GO_DIR := oa-scanner
CST_CONFIG := test/container-structure-test.yaml
# Architecture docs (docs/tooling): the CALM CLI in a local image built from
# docs/tooling/calm-cli.Containerfile: the ECR copy of the official node image
# (not Docker Hub), Chromium and @finos/calm-cli.
CONTAINER_ENGINE ?= docker
NODE_IMAGE ?= public.ecr.aws/docker/library/node:22-alpine
CALM_CLI_VERSION ?= 1.76.0
DOCS_ENV = CONTAINER_ENGINE=$(CONTAINER_ENGINE) NODE_IMAGE=$(NODE_IMAGE) CALM_CLI_VERSION=$(CALM_CLI_VERSION)

.PHONY: validate test cover image cst docs docs-local calm-validate hooks pre-push

# The code checks of the CI workflow (.github/workflows/ci.yml).
validate:
	cd $(GO_DIR) && { \
		unformatted=$$(gofmt -l .); \
		if [ -n "$$unformatted" ]; then \
			echo "These files are not gofmt-formatted:"; \
			echo "$$unformatted"; \
			echo "run gofmt -w"; \
			exit 1; \
		fi; \
	}
	cd $(GO_DIR) && if [ ! -f go.sum ]; then go mod tidy; fi
	cd $(GO_DIR) && go mod tidy -diff && go mod verify && go vet ./...
	cd $(GO_DIR) && go run honnef.co/go/tools/cmd/staticcheck@latest ./...
	cd $(GO_DIR) && go run golang.org/x/vuln/cmd/govulncheck@latest ./...

test:
	cd $(GO_DIR) && go test -race -count=1 -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

# Run the Go validation and unit-test jobs from .github/workflows/ci.yml.
ci: validate test

cover:
	cd $(GO_DIR) && go test -count=1 -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

image:
	docker build -f $(CONTAINERFILE) -t $(IMAGE) $(BUILD_CONTEXT)

cst: image
	container-structure-test test --image $(IMAGE) --config $(CST_CONFIG)

# Architecture docs (see docs/README.md). calm-validate checks the CALM model;
# docs validates it and generates the pages and diagrams in docs/ with
# `calm docify`, in a container. docs-local uses npx and a local Chromium
# (CALM_BROWSER).
calm-validate:
	$(DOCS_ENV) CALM_CLI=container ./docs/tooling/validate.sh

docs:
	$(DOCS_ENV) CALM_CLI=container ./docs/tooling/generate.sh

docs-local:
	CALM_CLI=local ./docs/tooling/generate.sh

# Git hooks in .githooks: pre-commit regenerates the docs when the CALM model
# changes; pre-push runs all tests and checks the docs are up to date.
hooks:
	git config core.hooksPath .githooks
	@echo "Git hooks installed from .githooks (pre-commit, pre-push)"

# Run the pre-push checks without pushing.
pre-push:
	PRE_PUSH_MANUAL=1 ./.githooks/pre-push
