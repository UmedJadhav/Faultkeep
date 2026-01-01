SHELL := /bin/sh
CARGO ?= cargo

.DEFAULT_GOAL := build

.PHONY: build check test fmt fmt-check lint doc

build:
	$(CARGO) build --workspace --all-targets

check:
	$(CARGO) check --workspace --all-targets --all-features

test:
	$(CARGO) test --workspace --all-features

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all -- --check

lint:
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings

doc:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps
