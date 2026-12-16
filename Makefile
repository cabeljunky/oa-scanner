IMAGE ?= oa-scanner:test
CONTAINERFILE ?= Containerfile
BUILD_CONTEXT ?= .
GO_DIR := oa-scanner
CST_CONFIG := test/container-structure-test.yaml
# Architecture images (docs/render.sh): PlantUML in a container.
CONTAINER_ENGINE ?= docker
PLANTUML_IMAGE ?= ghcr.io/plantuml/plantuml:1.2026.10
# CALM CLI (docs/validate.sh) in a Node container. From the ECR mirror of the
# official image, not Docker Hub.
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

# Architecture docs (see docs/README.md). calm-validate checks the CALM model
# with the FINOS CALM CLI in a container; docs also renders docs/images with
# PlantUML in a container. docs-local uses a local PlantUML and npx.
calm-validate:
	$(DOCS_ENV) CALM_CLI=container ./docs/validate.sh

docs:
	$(DOCS_ENV) CALM_CLI=container PLANTUML=container PLANTUML_IMAGE=$(PLANTUML_IMAGE) ./docs/render.sh

docs-local:
	CALM_CLI=local PLANTUML=local ./docs/render.sh

# Git hooks in .githooks: pre-push runs all tests and regenerates the docs.
hooks:
	git config core.hooksPath .githooks
	@echo "Git hooks installed from .githooks (pre-push)"

# Run the pre-push checks without pushing.
pre-push:
	PRE_PUSH_MANUAL=1 ./.githooks/pre-push
