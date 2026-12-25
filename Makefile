BINARY    := cagecheck
PKG       := ./cmd/cagecheck
VERSION   ?= 0.2.0
LDFLAGS   := -s -w -X github.com/SiluPanda/cagecheck/internal/probes.ToolVersion=$(VERSION)
PLATFORMS := darwin/arm64 darwin/amd64 linux/amd64 linux/arm64

.PHONY: all build build-all package test vet lint-deps lint-scripts install clean

all: lint-deps lint-scripts vet test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

install:
	CGO_ENABLED=0 go install -trimpath -ldflags="$(LDFLAGS)" $(PKG)

build-all:
	@mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "Building $(BINARY)-$$os-$$arch..."; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o "dist/$(BINARY)-$$os-$$arch" $(PKG); \
	done

package: lint-deps
	@rm -rf dist
	@mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		stage="dist/.stage-$$os-$$arch"; \
		archive="$(BINARY)_v$(VERSION)_$${os}_$${arch}.tar.gz"; \
		mkdir -p "$$stage/profiles"; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o "$$stage/$(BINARY)" $(PKG); \
		cp README.md LICENSE "$$stage/"; \
		cp profiles/strict-seatbelt.sb "$$stage/profiles/"; \
		tar -C "$$stage" -czf "dist/$$archive" "$(BINARY)" README.md LICENSE profiles/strict-seatbelt.sb; \
		rm -rf "$$stage"; \
	done
	@cd dist && (command -v sha256sum >/dev/null 2>&1 && sha256sum *.tar.gz || shasum -a 256 *.tar.gz) > checksums.txt
	@cat dist/checksums.txt

test:
	go test -race -count=1 -v ./...

vet:
	go vet ./...

lint-deps:
	@if grep -q '^require' go.mod; then \
		echo "ERROR: cagecheck must remain zero third-party dependencies"; exit 1; \
	fi
	@echo "OK: zero third-party dependencies in go.mod"

lint-scripts:
	@sh -n install.sh && sh -n scripts/install.sh
	@echo "OK: install scripts syntax valid"

clean:
	rm -rf bin dist coverage.txt
