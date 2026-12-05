include packaging/pins.env

CONTAINER_TOOL ?= docker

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
		--build-arg FEDORA_DIGEST=$(FEDORA_DIGEST) \
		--build-arg LIBFPRINT_COMMIT=$(LIBFPRINT_COMMIT) \
		--target export \
		--output type=local,dest=dist \
		-f packaging/Dockerfile.rpm .

deb:
	mkdir -p dist
	$(CONTAINER_TOOL) build \
		--build-arg RUST_DEBIAN_DIGEST=$(RUST_DEBIAN_DIGEST) \
		--target export \
		--output type=local,dest=dist \
		-f packaging/Dockerfile.deb .

packages: rpm deb

libfprint-fedora:
	mkdir -p dist/libfprint
	$(CONTAINER_TOOL) build \
		--build-arg FEDORA_VERSION=$(FEDORA_VERSION) \
		--build-arg FEDORA_DIGEST=$(FEDORA_DIGEST) \
		--build-arg LIBFPRINT_COMMIT=$(LIBFPRINT_COMMIT) \
		--target export \
		--output type=local,dest=dist/libfprint \
		-f packaging/Dockerfile.libfprint-fedora .

libfprint-debian:
	mkdir -p dist/libfprint-debian
	$(CONTAINER_TOOL) build \
		--build-arg RUST_DEBIAN_DIGEST=$(RUST_DEBIAN_DIGEST) \
		--build-arg LIBFPRINT_COMMIT=$(LIBFPRINT_COMMIT) \
		--target export \
		--output type=local,dest=dist/libfprint-debian \
		-f packaging/Dockerfile.libfprint-debian .

install-libfprint-fedora: libfprint-fedora
	@if [ ! -f /etc/fedora-release ] || [ "$$(uname -m)" != "x86_64" ]; then \
		echo "Error: install-libfprint-fedora is intended for x86_64 Fedora hosts only." >&2; \
		exit 1; \
	fi
	@if rpm -q goodix-533c-driver >/dev/null 2>&1; then \
		echo "Error: goodix-533c-driver RPM is installed. Use 'sudo dnf install/upgrade' instead." >&2; \
		exit 1; \
	fi
	@LIBFPRINT_NVR="$$(rpm -q --qf '%{VERSION}-%{RELEASE}' libfprint 2>/dev/null || echo unknown)"; \
	BACKUP_DIR="/var/lib/goodix-533c"; \
	BACKUP_FILE="$${BACKUP_DIR}/libfprint-2.so.2.0.0.$${LIBFPRINT_NVR}.bak"; \
	sudo mkdir -p "$${BACKUP_DIR}"; \
	if [ ! -f "$${BACKUP_FILE}" ] && [ -f /usr/lib64/libfprint-2.so.2.0.0 ]; then \
		sudo cp -a /usr/lib64/libfprint-2.so.2.0.0 "$${BACKUP_FILE}"; \
	fi
	sudo install -m 0755 dist/libfprint/libgoodix_533c.so.0 /usr/lib64/libgoodix_533c.so.0
	sudo ln -sf libgoodix_533c.so.0 /usr/lib64/libgoodix_533c.so
	sudo install -m 0755 dist/libfprint/libfprint-2.so.2.0.0 /usr/lib64/libfprint-2.so.2.0.0
	sudo restorecon -v /usr/lib64/libgoodix_533c.so.0 /usr/lib64/libfprint-2.so.2.0.0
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
	@LIBFPRINT_NVR="$$(rpm -q --qf '%{VERSION}-%{RELEASE}' libfprint 2>/dev/null || echo unknown)"; \
	BACKUP_FILE="/var/lib/goodix-533c/libfprint-2.so.2.0.0.$${LIBFPRINT_NVR}.bak"; \
	if [ -f "$${BACKUP_FILE}" ]; then \
		sudo install -m 0755 "$${BACKUP_FILE}" /usr/lib64/libfprint-2.so.2.0.0; \
		sudo restorecon -v /usr/lib64/libfprint-2.so.2.0.0; \
	else \
		echo "No matching backup for libfprint $${LIBFPRINT_NVR}; reinstalling distro libfprint..." >&2; \
		sudo dnf reinstall -y libfprint; \
	fi
	@if command -v semodule >/dev/null 2>&1; then \
		sudo semodule -r goodix533c_fprintd 2>/dev/null || true; \
	fi
	sudo rm -f /usr/lib64/libgoodix_533c.so /usr/lib64/libgoodix_533c.so.0
	sudo ldconfig
	sudo systemctl restart fprintd

clean:
	cargo clean
	rm -rf dist
