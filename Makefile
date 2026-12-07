PYTHON ?= python3

.PHONY: help audit audit-strict docs tests links rust-labs verify

help:
	@printf '%s\n' 'make audit        - inventory non-executing code syntax and Markdown review candidates' 'make audit-strict - require maintained Python and shell syntax to parse' 'make docs         - run existing numbered-list and duplicate-section checks' 'make tests        - run isolated hardening and tool regression tests' 'make links        - offline Markdown file and anchor check (requires lychee)' 'make rust-labs    - format, Clippy and tests for the Rust security labs (requires cargo)' 'make verify      - audit-strict, docs and tests (not a live/hardware certification)'

audit:
	$(PYTHON) -B tools/repository_quality_audit.py --max-items 120

audit-strict:
	$(PYTHON) -B tools/repository_quality_audit.py --strict-syntax --max-items 40

docs:
	$(PYTHON) -B tools/check_duplicate_sections.py
	$(PYTHON) -B tools/check_markdown_numbered_lists.py
	$(PYTHON) -B tools/check_markdown_code_blocks.py .

tests:
	$(PYTHON) -B Algorithms/labs/algorithm_lab.py
	$(PYTHON) -B -m unittest discover -s tests/hardening -v
	$(PYTHON) -B -m unittest discover -s tools/tests -v
	$(PYTHON) -B -m unittest discover -s Programming/programs -p 'test_*.py' -v
	$(PYTHON) -B Programming/tools/build_script_index.py --check

links:
	@command -v lychee >/dev/null || { echo 'Install the lychee link checker first (see .github/workflows/link-check.yml)' >&2; exit 2; }
	lychee --offline --include-fragments --no-progress './**/*.md'

rust-labs:
	@command -v cargo >/dev/null || { echo 'Install Rust with rustup first (see Rust/README.md)' >&2; exit 2; }
	cd Rust/labs && cargo fmt --all --check
	cd Rust/labs && cargo clippy --workspace --all-targets --locked -- -D warnings
	cd Rust/labs && cargo test --workspace --locked

verify: audit-strict docs tests
