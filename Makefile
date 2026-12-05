.PHONY: fmt fmt-check lint test check build release clean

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

clean:
	cargo clean
