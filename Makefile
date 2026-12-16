IMAGE ?= oa-scanner:test
CONTAINERFILE ?= Containerfile
BUILD_CONTEXT ?= .
GO_DIR := oa-scanner
CST_CONFIG := test/container-structure-test.yaml

.PHONY: ci validate test cover image cst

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
