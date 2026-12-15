IMAGE ?= oa-scanner:test
CONTAINERFILE ?= Containerfile
BUILD_CONTEXT ?= .
GO_DIR := oa-scanner
CST_CONFIG := test/container-structure-test.yaml

.PHONY: validate test cover image cst

# The code checks of the CI workflow (.github/workflows/ci.yml).
validate:
	cd $(GO_DIR) && test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run gofmt -w"; exit 1; }
	cd $(GO_DIR) && go mod tidy -diff && go mod verify && go vet ./...
	cd $(GO_DIR) && go run honnef.co/go/tools/cmd/staticcheck@latest ./...
	cd $(GO_DIR) && go run golang.org/x/vuln/cmd/govulncheck@latest ./...

test:
	cd $(GO_DIR) && go vet ./... && go test -race -count=1 ./...

cover:
	cd $(GO_DIR) && go test -count=1 -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

image:
	docker build -f $(CONTAINERFILE) -t $(IMAGE) $(BUILD_CONTEXT)

cst: image
	container-structure-test test --image $(IMAGE) --config $(CST_CONFIG)
