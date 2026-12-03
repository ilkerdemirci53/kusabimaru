BINARY  := kusabi
MAIN    := ./cmd/kusabi
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GOARCH  ?= $(shell go env GOARCH)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
# Install location: `sudo make install` or `make install PREFIX=~/.local`.
PREFIX  ?= /usr/local
BINDIR  := $(DESTDIR)$(PREFIX)/bin
# Extra flags for go test, e.g. `make test TESTFLAGS=-count=1`.
TESTFLAGS ?=
ARGS ?= ports

.PHONY: build test test-race lint vuln run clean install uninstall

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) $(MAIN)

test:
	go test $(TESTFLAGS) ./...

# The race detector needs cgo and a C compiler (sudo apt install gcc).
test-race:
	CGO_ENABLED=1 go test -race $(TESTFLAGS) ./...

lint:
	golangci-lint run ./...

vuln:
	govulncheck ./...

run:
	go run $(MAIN) $(ARGS)

clean:
	rm -f $(BINARY)
	rm -rf dist

# install copies the binary built by `make build`; it never builds as root.
install:
	@test -f $(BINARY) || { echo "run make build first" >&2; exit 1; }
	install -d -m 0755 "$(BINDIR)"
	install -m 0755 $(BINARY) "$(BINDIR)/kusabi"

uninstall:
	rm -f "$(BINDIR)/kusabi"
