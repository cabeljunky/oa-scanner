IMAGE ?= oa-scanner:test
CONTAINERFILE ?= Containerfile
BUILD_CONTEXT ?= .
GO_DIR := oa-scanner
CST_CONFIG := test/container-structure-test.yaml

.PHONY: test cover image cst

test:
	cd $(GO_DIR) && go vet ./... && go test -race -count=1 ./...

cover:
	cd $(GO_DIR) && go test -count=1 -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

image:
	docker build -f $(CONTAINERFILE) -t $(IMAGE) $(BUILD_CONTEXT)

cst: image
	container-structure-test test --image $(IMAGE) --config $(CST_CONFIG)
