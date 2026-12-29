PYTHON ?= python3

.PHONY: help audit audit-strict docs mistakes tests links lint freshness claims sources stats rust-labs verify

help:
	@printf '%s\n' 'make audit        - inventory non-executing code syntax and Markdown review candidates' 'make audit-strict - require maintained Python and shell syntax to parse' 'make docs         - check page layout, navigation, numbered lists, duplicates and guide metadata' 'make mistakes     - look for known wrong commands, commented-out command blocks and uncredited copied scripts' 'make tests        - run isolated hardening and tool regression tests' 'make links        - offline Markdown file and anchor check (requires lychee)' 'make lint         - actionlint, zizmor, ShellCheck and Ruff gates (see tools/requirements-code-quality.txt)' 'make freshness    - print the content freshness review queue' 'make claims       - list claims added on this branch without a source nearby' 'make sources      - check the status of cited CVEs, RFCs, projects and versions (network; set GITHUB_TOKEN)' 'make stats        - refresh the README statistics block' 'make rust-labs    - format, Clippy and tests for the Rust security labs (requires cargo)' 'make verify      - audit-strict, docs, mistakes and tests (not a live/hardware certification)'

audit:
	$(PYTHON) -B tools/repository_quality_audit.py --max-items 120

audit-strict:
	$(PYTHON) -B tools/repository_quality_audit.py --strict-syntax --max-items 40

docs:
	$(PYTHON) -B tools/check_page_layout.py
	$(PYTHON) -B tools/check_section_navigation.py
	$(PYTHON) -B tools/check_duplicate_sections.py
	$(PYTHON) -B tools/check_cross_file_duplicates.py
	$(PYTHON) -B tools/guide_metadata.py --check
	$(PYTHON) -B tools/check_markdown_numbered_lists.py
	$(PYTHON) -B tools/check_markdown_code_blocks.py .

mistakes:
	$(PYTHON) -B tools/known_mistakes.py

tests:
	$(PYTHON) -B Algorithms/labs/algorithm_lab.py
	$(PYTHON) -B -m unittest discover -s tests/hardening -v
	$(PYTHON) -B -m unittest discover -s tools/tests -v
	$(PYTHON) -B -m unittest discover -s Programming/programs -p 'test_*.py' -v
	$(PYTHON) -B Programming/tools/build_script_index.py --check

links:
	@command -v lychee >/dev/null || { echo 'Install the lychee link checker first (see .github/workflows/link-check.yml)' >&2; exit 2; }
	lychee --offline --include-fragments --no-progress './**/*.md'

lint:
	@command -v ruff >/dev/null && command -v shellcheck >/dev/null && command -v zizmor >/dev/null || { echo 'pip install --require-hashes --only-binary=:all: -r tools/requirements-code-quality.txt' >&2; exit 2; }
	git ls-files -z '*.sh' ':!:Scripts/GO/**' | xargs -0 shellcheck -S error
	ruff check --select E9,F63,F7,F82 --extend-exclude 'Scripts/GO' .
	zizmor --offline --min-severity medium .github/workflows
	@command -v actionlint >/dev/null && actionlint || echo 'actionlint not installed; skipped (CI runs it)'

freshness:
	$(PYTHON) -B tools/content_freshness_audit.py

claims:
	$(PYTHON) -B tools/claim_review.py origin/main

sources:
	$(PYTHON) -B tools/source_status_audit.py

stats:
	$(PYTHON) -B tools/update_readme_stats.py

rust-labs:
	@command -v cargo >/dev/null || { echo 'Install Rust with rustup first (see Programming/Rust/README.md)' >&2; exit 2; }
	cd Programming/Rust/labs && cargo fmt --all --check
	cd Programming/Rust/labs && cargo clippy --workspace --all-targets --locked -- -D warnings
	cd Programming/Rust/labs && cargo test --workspace --locked

verify: audit-strict docs mistakes tests
