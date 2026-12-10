.PHONY: check fmt fmt-check clippy test doc msrv audit python-check python-msrv python-audit notices
PYTHON_MANIFEST := bindings/python/Cargo.toml
PYTHON ?= python3
RUFF := uv tool run --from 'ruff>=0.14,<1' ruff
check: fmt-check clippy test doc
fmt:
	cargo fmt --all
	cargo fmt --manifest-path $(PYTHON_MANIFEST) --all
fmt-check:
	cargo fmt --all --check
# Every feature, then each server identity alone, as a provider takes it.
clippy:
	cargo clippy --locked --all-targets --all-features -- -D warnings
	cargo clippy --locked --all-targets --no-default-features --features google-cloud -- -D warnings
	cargo clippy --locked --all-targets --no-default-features --features microsoft-entra -- -D warnings
test:
	cargo test --locked --all-features
	cargo test --locked --no-default-features --features google-cloud --lib
	cargo test --locked --no-default-features --features microsoft-entra --lib
doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
msrv:
	cargo +1.92.0 test --locked --all-features
audit:
	cargo deny check
# The Python bindings, a workspace of their own: the crate's gates above never
# need a Python interpreter. python-check builds the wheel and tests it
# installed (scripts/check-python.py); it needs uv.
python-check:
	cargo fmt --manifest-path $(PYTHON_MANIFEST) --all --check
	cargo clippy --manifest-path $(PYTHON_MANIFEST) --locked --all-targets -- -D warnings
	RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path $(PYTHON_MANIFEST) --locked --no-deps
	$(RUFF) check
	$(RUFF) format --check
	$(PYTHON) scripts/check-python.py
python-msrv:
	cargo +1.92.0 check --manifest-path $(PYTHON_MANIFEST) --locked --all-targets
python-audit:
	cargo deny --manifest-path $(PYTHON_MANIFEST) --config deny.toml check
# The wheel's third-party notices, after a dependency change of the bindings.
notices:
	$(PYTHON) scripts/native-notices.py write
