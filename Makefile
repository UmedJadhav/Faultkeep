SHELL := /bin/sh
CARGO ?= cargo
NIGHTLY_TOOLCHAIN ?= nightly
NIGHTLY_CARGO ?= cargo +$(NIGHTLY_TOOLCHAIN)

.DEFAULT_GOAL := build

.PHONY: build foundations run-foundation testkit agent-verify control-verify plugin-example-verify functions-verify fleet-verify qualification-verify cli-verify lab-binaries-verify packaging-verify acceptance-verify lab-plan lab-run lab-binary-reprovision security-verify fuzz-build fuzz-verify miri-verify loom-verify sanitizer-verify release-artifacts check test fmt fmt-check lint doc deny ci linux-runtime-verify linux-agent-verify linux-fd-verify clean

build:
	$(CARGO) build --workspace --all-targets

foundations:
	$(CARGO) build --package faultkeep-foundations --bins

run-foundation:
	@test -n "$(BIN)" || { echo "usage: make run-foundation BIN=<binary>" >&2; exit 2; }
	$(CARGO) run --package faultkeep-foundations --bin "$(BIN)"

testkit:
	$(CARGO) test --package faultkeep-testkit --all-targets

agent-verify:
	$(CARGO) test --package faultkeep-agent --all-targets

control-verify:
	$(CARGO) test --package faultkeep-control --all-targets
	$(CARGO) test --package faultkeep-services --all-targets

plugin-example-verify:
	$(CARGO) test --package faultkeep-plugin-sdk --all-targets
	$(CARGO) test --package faultkeep-actor-plugin --all-targets

functions-verify:
	$(CARGO) test --package faultkeep-functions --all-targets

fleet-verify:
	$(CARGO) test --package faultkeep-acceptance --all-targets
	$(CARGO) run --quiet --package faultkeep-acceptance --bin faultkeep-acceptance -- --json >/dev/null

qualification-verify:
	$(CARGO) test --package faultkeep-qualification --all-targets
	$(CARGO) run --quiet --package faultkeep-qualification --bin faultkeep-workload -- \
		--scenario invocation --requests 32 --concurrency 4 --seed 1 >/dev/null

cli-verify:
	$(CARGO) test --package faultkeep-cli --all-targets

lab-binaries-verify:
	$(CARGO) test --package faultkeep-lab --all-targets
	ruby lab/scripts/validate_inventory.rb

packaging-verify:
	sh packaging/tests/backup-scripts.sh
	sh packaging/tests/release-scripts.sh
	sh packaging/tests/release-artifacts.sh

acceptance-verify: agent-verify control-verify plugin-example-verify functions-verify fleet-verify qualification-verify cli-verify lab-binaries-verify packaging-verify

lab-plan:
	./lab/scripts/validate.sh

lab-run:
	./lab/scripts/run.sh

lab-binary-reprovision:
	./lab/scripts/reprovision_binaries.sh

security-verify:
	@command -v cargo-audit >/dev/null || { echo "security-verify requires cargo-audit" >&2; exit 2; }
	@command -v cargo-deny >/dev/null || { echo "security-verify requires cargo-deny" >&2; exit 2; }
	./scripts/secret-scan.sh
	$(CARGO) audit --deny warnings
	$(CARGO) deny check

fuzz-build:
	@command -v cargo-fuzz >/dev/null || { echo "fuzz-build requires cargo-fuzz" >&2; exit 2; }
	$(NIGHTLY_CARGO) fuzz build --fuzz-dir fuzz

fuzz-verify: fuzz-build
	@for target in manifest protocol archive api_wire; do \
		$(NIGHTLY_CARGO) fuzz run --fuzz-dir fuzz "$$target" -- -max_total_time="$${FUZZ_SECONDS:-30}"; \
	done

miri-verify:
	MIRIFLAGS="-Zmiri-disable-isolation" \
		$(NIGHTLY_CARGO) miri test --locked --target x86_64-unknown-linux-gnu \
		--package faultkeep-io-uring --lib

loom-verify:
	$(CARGO) test --locked --package faultkeep-runtime-kernel \
		--test executor_loom --test multi_executor_loom

sanitizer-verify:
	@test "$$(uname -s)" = Linux || { echo "sanitizer-verify requires Linux" >&2; exit 2; }
	RUSTFLAGS="-Zsanitizer=address" \
		$(NIGHTLY_CARGO) test -Zbuild-std --locked --target x86_64-unknown-linux-gnu \
		--package faultkeep-runtime-kernel --lib

release-artifacts:
	./scripts/release-artifacts.sh "$${OUTPUT_DIR:-dist}"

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

deny:
	$(CARGO) deny check

ci: fmt-check lint test doc fleet-verify qualification-verify packaging-verify

linux-runtime-verify:
	@test "$$(uname -s)" = Linux || { echo "linux-runtime-verify requires Linux" >&2; exit 2; }
	$(CARGO) test --package faultkeep-runtime-kernel \
		--test linux_fd --test linux_fd_leak --test epoll_reactor \
		--test async_resource_facade --test file_io \
		--test completion_backend_state --test io_uring_probe \
		--test runtime_integration
	$(CARGO) test --package faultkeep-io-uring

linux-agent-verify:
	@test "$$(uname -s)" = Linux || { echo "linux-agent-verify requires Linux" >&2; exit 2; }
	$(CARGO) test --package faultkeep-agent --all-targets

linux-fd-verify:
	@test "$$(uname -s)" = Linux || { echo "linux-fd-verify requires Linux" >&2; exit 2; }
	@command -v strace >/dev/null || { echo "linux-fd-verify requires strace" >&2; exit 2; }
	$(CARGO) test --package faultkeep-runtime-kernel --test linux_fd --test linux_fd_leak
	$(CARGO) build --package faultkeep-runtime-kernel --example linux_fd_trace
	strace -f -e trace=eventfd2,fcntl,read,write,close -o "$${TRACE_OUT:-/tmp/faultkeep-linux-fd.strace}" \
		target/debug/examples/linux_fd_trace

clean:
	$(CARGO) clean

.PHONY: service-journey service-journey-components release-panic-verify
service-journey:
	python3 demo/service-journey/podman_demo.py --root "$${JOURNEY_OUTPUT:?set JOURNEY_OUTPUT to a new evidence directory}"

service-journey-components:
	$(CARGO) build --locked --release -p faultkeep-journey
	python3 demo/service-journey/journey.py run --components-only --binary "$${CARGO_TARGET_DIR:-target}/release/faultkeep-journey" --root "$${JOURNEY_OUTPUT:?set JOURNEY_OUTPUT to a new evidence directory}"

release-panic-verify:
	$(CARGO) build --locked --release -p faultkeep-runtime-kernel --example release_panic_smoke
	python3 -c 'import os, subprocess; subprocess.run([os.environ.get("CARGO_TARGET_DIR", "target") + "/release/examples/release_panic_smoke"], check=True, timeout=20)'
