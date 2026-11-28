# cauterp build entry points.
#
# `make check` is the exact set CI runs (formatting, lints, tests and the
# --dump-config round trip); `make smoke` builds the release profile — the
# artifact the installers ship — and runs the end-to-end test against a real
# listener. Every cargo invocation passes --locked, so a build never silently
# rewrites Cargo.lock.
#
# Building is expensive (rama pulls in aws-lc, which compiles C): run one
# target at a time and let cargo's own lock serialise concurrent runs.

CARGO ?= cargo
CAUTERP_BIN ?= target/release/cauterp

.DEFAULT_GOAL := help
.PHONY: help build release check fmt clippy test config-roundtrip lint-scripts validate smoke install docker clean

help: ## Show the available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Debug build of the binary
	$(CARGO) build --locked

release: ## Release build (LTO, one codegen unit, stripped) — what the installers use
	$(CARGO) build --release --locked

check: fmt clippy test config-roundtrip ## Formatting, lints, tests and config round trip (what CI runs)

fmt: ## Formatting check (edition pinned in .rustfmt.toml)
	$(CARGO) fmt --all -- --check

clippy: ## Lints, warnings denied
	$(CARGO) clippy --all-targets --locked -- -D warnings

# Not part of `check`: shellcheck is not a cargo tool, and a developer without it
# must still be able to run the Rust gate. CI invokes this target directly.
lint-scripts: ## Shellcheck every script in scripts/ (needs shellcheck)
	shellcheck -x scripts/*.sh

test: ## Unit tests
	$(CARGO) test --locked

# The dump is valid config in the same schema, so feeding it back in has to
# succeed and produce the same normalised document. This reads no
# certificates (`--certs-dir /nonexistent`), so it needs no setup.
config-roundtrip: ## Prove --dump-config output is stable and still valid input
	@set -euo pipefail; \
	tmp="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmp"' EXIT; \
	$(CARGO) run --quiet --locked -- --dump-config --config config.yaml --certs-dir /nonexistent >"$$tmp/effective.yaml"; \
	test -s "$$tmp/effective.yaml"; \
	$(CARGO) run --quiet --locked -- --dump-config --config "$$tmp/effective.yaml" --certs-dir /nonexistent >"$$tmp/effective-2.yaml"; \
	diff -u "$$tmp/effective.yaml" "$$tmp/effective-2.yaml"

validate: release ## Pre-deploy gate: config + certificates, then exit (needs certs/)
	$(CARGO) run --release --locked -- --validate --config config.yaml --certs-dir certs

smoke: release ## End-to-end test against a real listener (needs curl, openssl, python3)
	CAUTERP_BIN="$(CAUTERP_BIN)" scripts/smoke-test.sh

install: ## Install as a systemd service (needs root)
	./scripts/install-systemd.sh

docker: ## Build the container image
	docker build --tag cauterp:latest .

clean: ## Remove build artifacts
	$(CARGO) clean
