GO ?= /usr/local/go/bin/go
BINARY ?= bin/egress-guard
LDFLAGS := -s -w

.PHONY: vet test build build-all clean

vet:
	$(GO) vet ./...

test:
	$(GO) test -race -v ./...

build:
	CGO_ENABLED=0 $(GO) build -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/egress-guard

build-all:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o dist/egress-guard-linux-amd64 ./cmd/egress-guard
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -ldflags="$(LDFLAGS)" -o dist/egress-guard-linux-arm64 ./cmd/egress-guard

clean:
	rm -rf bin/egress-guard dist/
