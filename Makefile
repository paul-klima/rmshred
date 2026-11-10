# All cargo invocations run with lower CPU priority so the machine stays usable.
NICE    ?= nice -n 10
CARGO   ?= $(NICE) cargo
WIN     := x86_64-pc-windows-gnu

.PHONY: build release test lint fmt fmt-check check-windows check build-windows clean

build:
	$(CARGO) build

release:
	$(CARGO) build --release

test:
	$(CARGO) test

lint:
	$(CARGO) clippy --all-targets -- -D warnings

fmt:
	$(CARGO) fmt

fmt-check:
	$(CARGO) fmt --check

# Cross-check only: compiles the Windows backend, runs nothing.
check-windows:
	$(CARGO) clippy --target $(WIN) --all-targets -- -D warnings

build-windows:
	$(CARGO) build --release --target $(WIN)

# Gate for merging into develop (docs/git-workflow.md).
check: fmt-check lint test check-windows

clean:
	$(CARGO) clean
