CONTAINER_TOOL ?= docker
FEDORA_VERSION ?= 45

.PHONY: fmt fmt-check lint test check build release rpm deb packages libfprint-fedora libfprint-debian install-libfprint-fedora uninstall-libfprint-fedora clean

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

libfprint-debian:
	mkdir -p dist/libfprint-debian
	$(CONTAINER_TOOL) build \
		--target export \
		--output type=local,dest=dist/libfprint-debian \
		-f packaging/Dockerfile.libfprint-debian .

install-libfprint-fedora: libfprint-fedora
	@if [ ! -f /etc/fedora-release ] || [ "$$(uname -m)" != "x86_64" ]; then \
		echo "Error: install-libfprint-fedora is intended for x86_64 Fedora hosts only." >&2; \
		exit 1; \
	fi
	@if [ ! -f /var/tmp/libfprint-2.so.2.0.0.fedora-bak ] && [ -f /usr/lib64/libfprint-2.so.2.0.0 ]; then \
		sudo cp -a /usr/lib64/libfprint-2.so.2.0.0 /var/tmp/libfprint-2.so.2.0.0.fedora-bak; \
	fi
	sudo install -m 0755 dist/libfprint/libgoodix_533c.so /usr/lib64/libgoodix_533c.so
	sudo install -m 0755 dist/libfprint/libfprint-2.so.2.0.0 /usr/lib64/libfprint-2.so.2.0.0
	sudo install -D -m 0644 udev/60-goodix-533c.rules /usr/lib/udev/rules.d/60-goodix-533c.rules
	sudo restorecon -v /usr/lib64/libgoodix_533c.so /usr/lib64/libfprint-2.so.2.0.0
	@if command -v checkmodule >/dev/null 2>&1 && command -v semodule_package >/dev/null 2>&1 && command -v semodule >/dev/null 2>&1; then \
		checkmodule -M -m -o dist/libfprint/goodix533c_fprintd.mod packaging/selinux/goodix533c_fprintd.te && \
		semodule_package -o dist/libfprint/goodix533c_fprintd.pp -m dist/libfprint/goodix533c_fprintd.mod && \
		sudo semodule -i dist/libfprint/goodix533c_fprintd.pp; \
	fi
	sudo ldconfig
	sudo udevadm control --reload-rules
	sudo systemctl restart fprintd
	fprintd-list "$$USER"

uninstall-libfprint-fedora:
	@if [ -f /var/tmp/libfprint-2.so.2.0.0.fedora-bak ]; then \
		sudo install -m 0755 /var/tmp/libfprint-2.so.2.0.0.fedora-bak /usr/lib64/libfprint-2.so.2.0.0; \
		sudo restorecon -v /usr/lib64/libfprint-2.so.2.0.0; \
	fi
	@if command -v semodule >/dev/null 2>&1; then \
		sudo semodule -r goodix533c_fprintd 2>/dev/null || true; \
	fi
	sudo rm -f /usr/lib64/libgoodix_533c.so
	sudo ldconfig
	sudo systemctl restart fprintd

clean:
	cargo clean
	rm -rf dist
