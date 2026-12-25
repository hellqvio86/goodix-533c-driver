include packaging/pins.env

CONTAINER_TOOL ?= docker

.PHONY: fmt fmt-check lint test check doctor build release rpm deb packages libfprint-fedora libfprint-debian install-libfprint-fedora uninstall-libfprint-fedora clean

fmt:
	cargo fmt

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --all-targets --all-features -- -D warnings

test:
	cargo test --all-targets

check: fmt-check lint test

doctor:
	@echo "==> Toolchain"
	@rustc --version
	@cargo --version
	@cargo fmt --version
	@cargo clippy --version
	@echo "==> Cargo.lock sync (--locked)"
	@cargo metadata --locked --format-version 1 >/dev/null
	@echo "[PASS] Cargo.lock is in sync"
	@echo "==> Container & C build tools"
	@command -v $(CONTAINER_TOOL) >/dev/null 2>&1 && echo "[PASS] $(CONTAINER_TOOL) found" || echo "[WARN] $(CONTAINER_TOOL) not found (needed for rpm/deb/libfprint builds)"
	@command -v cc >/dev/null 2>&1 && echo "[PASS] cc found" || echo "[WARN] cc not found"
	@echo "==> USB hardware presence"
	@if command -v lsusb >/dev/null 2>&1 && lsusb -d 27c6:533c >/dev/null 2>&1; then \
		echo "[INFO] Live 27c6:533c sensor attached (note: scripted_capture no-hardware assertion expects no live device)"; \
	else \
		echo "[INFO] No live 27c6:533c sensor attached"; \
	fi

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
	sudo install -d -m 0755 /usr/lib64/goodix-533c /etc/systemd/system/fprintd.service.d
	sudo install -m 0755 dist/libfprint/libgoodix_533c.so.0 /usr/lib64/libgoodix_533c.so.0
	sudo ln -sf libgoodix_533c.so.0 /usr/lib64/libgoodix_533c.so
	sudo install -m 0755 dist/libfprint/libfprint-2.so.2.0.0 /usr/lib64/goodix-533c/libfprint-2.so.2.0.0
	sudo ln -sf libfprint-2.so.2.0.0 /usr/lib64/goodix-533c/libfprint-2.so.2
	printf '[Service]\nEnvironment="LD_LIBRARY_PATH=/usr/lib64/goodix-533c"\n' | sudo tee /etc/systemd/system/fprintd.service.d/goodix-533c.conf >/dev/null
	sudo restorecon -Rv /usr/lib64/libgoodix_533c.so.0 /usr/lib64/goodix-533c
	@if command -v checkmodule >/dev/null 2>&1 && command -v semodule_package >/dev/null 2>&1 && command -v semodule >/dev/null 2>&1; then \
		checkmodule -M -m -o dist/libfprint/goodix533c_fprintd.mod packaging/selinux/goodix533c_fprintd.te && \
		semodule_package -o dist/libfprint/goodix533c_fprintd.pp -m dist/libfprint/goodix533c_fprintd.mod && \
		sudo semodule -i dist/libfprint/goodix533c_fprintd.pp; \
	fi
	sudo ldconfig
	sudo udevadm control --reload-rules
	sudo systemctl daemon-reload
	sudo systemctl restart fprintd
	fprintd-list "$$USER"

uninstall-libfprint-fedora:
	sudo rm -f /etc/systemd/system/fprintd.service.d/goodix-533c.conf
	sudo rmdir /etc/systemd/system/fprintd.service.d 2>/dev/null || true
	sudo rm -rf /usr/lib64/goodix-533c
	@if command -v semodule >/dev/null 2>&1; then \
		sudo semodule -r goodix533c_fprintd 2>/dev/null || true; \
	fi
	sudo rm -f /usr/lib64/libgoodix_533c.so /usr/lib64/libgoodix_533c.so.0
	sudo ldconfig
	sudo systemctl daemon-reload
	sudo systemctl restart fprintd

clean:
	cargo clean
	rm -rf dist
