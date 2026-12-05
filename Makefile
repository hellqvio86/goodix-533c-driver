CONTAINER_TOOL ?= docker
FEDORA_VERSION ?= 45

.PHONY: fmt fmt-check lint test check build release rpm deb packages libfprint-fedora clean

fmt:
	cargo fmt

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --all-targets --all-features -- -D warnings

test:
	cargo test --all-targets

check: fmt-check lint test

build:
	cargo build

release:
	cargo build --release

rpm:
	mkdir -p dist
	$(CONTAINER_TOOL) build \
		--build-arg FEDORA_VERSION=$(FEDORA_VERSION) \
		--target export \
		--output type=local,dest=dist \
		-f packaging/Dockerfile.rpm .

deb:
	mkdir -p dist
	$(CONTAINER_TOOL) build \
		--target export \
		--output type=local,dest=dist \
		-f packaging/Dockerfile.deb .

packages: rpm deb

libfprint-fedora:
	mkdir -p dist/libfprint
	$(CONTAINER_TOOL) build \
		--build-arg FEDORA_VERSION=$(FEDORA_VERSION) \
		--target export \
		--output type=local,dest=dist/libfprint \
		-f packaging/Dockerfile.libfprint-fedora .

clean:
	cargo clean
	rm -rf dist
