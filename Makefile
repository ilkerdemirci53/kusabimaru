BINARY  := kusabi
MAIN    := ./cmd/kusabi
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GOARCH  ?= $(shell go env GOARCH)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
# Extra flags for go test, e.g. `make test TESTFLAGS=-race` (needs cgo).
TESTFLAGS ?=
ARGS ?= ports

.PHONY: build test lint vuln run clean

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) $(MAIN)

test:
	go test $(TESTFLAGS) ./...

lint:
	golangci-lint run ./...

vuln:
	govulncheck ./...

run:
	go run $(MAIN) $(ARGS)

clean:
	rm -f $(BINARY)
	rm -rf dist
