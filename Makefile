APP := netalertx
BIN_DIR := bin

.PHONY: all build build-darwin-arm64 build-darwin-amd64 build-linux test vet vet-darwin lint deadcode vuln clean \
	format-check secrets-check install-hooks verify-fast fuzz ui-smoke verify

all: test build

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/$(APP) ./cmd/netalertx

build-darwin-arm64:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/$(APP)-darwin-arm64 ./cmd/netalertx

build-darwin-amd64:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/$(APP)-darwin-amd64 ./cmd/netalertx

build-linux:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/$(APP)-linux-amd64 ./cmd/netalertx

test:
	go test -race ./...

vet:
	go vet ./...

vet-darwin:
	GOOS=darwin GOARCH=arm64 go vet ./...

lint:
	golangci-lint run ./...

deadcode:
	@out=$$(deadcode ./cmd/netalertx) || exit $$?; \
	if [ -n "$$out" ]; then \
		printf 'Unreachable code detected:\n%s\n' "$$out" >&2; \
		exit 1; \
	fi

vuln:
	govulncheck ./...

format-check:
	@files=$$(gofmt -l .) || exit $$?; \
	if [ -n "$$files" ]; then \
		printf 'Go files need gofmt:\n%s\n' "$$files" >&2; \
		exit 1; \
	fi

secrets-check:
	./scripts/check-secrets-pii.sh --all

install-hooks:
	git config core.hooksPath .githooks
	@printf 'Installed git hooks from .githooks (pre-commit secrets/PII guard active)\n'

verify-fast: format-check vet vet-darwin lint test
	node --check internal/web/static/app.js

fuzz:
	@set -eu; \
	packages=$$(go list ./internal/scanner/...); \
	for package in $$packages; do \
		tests=$$(go test "$$package" -list '^Fuzz'); \
		targets=$$(printf '%s\n' "$$tests" | sed -n '/^Fuzz[[:alnum:]_]*$$/p'); \
		for target in $$targets; do \
			go test "$$package" -run '^$$' -fuzz "^$$target\$$" -fuzztime 5s; \
		done; \
	done

ui-smoke: build
	node scripts/ui-smoke.mjs

verify: verify-fast secrets-check deadcode build-darwin-arm64 build-linux ui-smoke

clean:
	rm -rf $(BIN_DIR)
