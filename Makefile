# KRYPT: build, test and package.  `make help` lists the targets.

MODULE  := github.com/Vasant18/krypt
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X $(MODULE)/internal/version.Version=$(VERSION) \
	-X $(MODULE)/internal/version.Commit=$(COMMIT) \
	-X $(MODULE)/internal/version.Date=$(DATE)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

# Archives name root as the owner, not the account that built them.
TAR_OWNER := $(shell tar --version 2>/dev/null | grep -q GNU && echo --owner=root:0 --group=root:0 || echo --uid 0 --gid 0 --uname root --gname root --no-xattrs --no-mac-metadata)

.PHONY: help build test vet race check dist docker clean install

help:
	@echo "build    krypt and kryptd into ./bin"
	@echo "test     go test -short ./..."
	@echo "race     the concurrent packages under the race detector"
	@echo "check    vet, test and race"
	@echo "dist     release tarballs and SHA256SUMS for $(PLATFORMS) in ./dist"
	@echo "docker   the kryptd and krypt images"
	@echo "install  krypt and kryptd into /usr/local/bin (PREFIX=/usr/local)"

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/krypt ./cmd/kryptd

vet:
	go vet ./...

test:
	go test -short ./...

race:
	go test -short -race ./server ./store/... ./vault

check: vet test race

dist:
	rm -rf dist && mkdir -p dist
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		name=krypt-$(VERSION)-$${os}-$${arch}; \
		mkdir -p dist/$$name; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$$name/ ./cmd/krypt ./cmd/kryptd; \
		cp -R README.md LICENSE CHANGELOG.md SECURITY.md examples dist/$$name/; \
		COPYFILE_DISABLE=1 tar $(TAR_OWNER) -C dist -czf dist/$$name.tar.gz $$name; \
		rm -rf dist/$$name; \
	done
	cd dist && shasum -a 256 *.tar.gz > SHA256SUMS
	@cat dist/SHA256SUMS

docker:
	docker build --target kryptd -t krypt/kryptd:$(VERSION) \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) .
	docker build --target krypt -t krypt/krypt:$(VERSION) \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) .

PREFIX ?= /usr/local
install: build
	install -m 0755 bin/krypt bin/kryptd $(PREFIX)/bin/

clean:
	rm -rf bin dist
