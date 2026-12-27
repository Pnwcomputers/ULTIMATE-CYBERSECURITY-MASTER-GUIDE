# 🧪 Hands-On Rust Security Labs

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../../README.md) · [Start Here](../../../START_HERE.md) · [Documentation Index](../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Four small defensive tools with tests**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../README.md)*

![Section](https://img.shields.io/badge/Section-Programming-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

> [!NOTE]
> **Scope:** all four tools work offline on files you supply or on your own machine's loopback interface. The sample log uses only documentation-reserved IP addresses ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737), [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849)) and invented usernames. Use real logs, captures and evidence only when you are authorized to handle them; see [LEGAL.md](../../../LEGAL.md).

**Prerequisites:** a Rust toolchain from [rustup](https://rustup.rs/) (Rust 1.88 or newer) and the first chapters of [Rust Fundamentals For Security](../rust-fundamentals-for-security.md).

## 🎯 Purpose

This folder is one Cargo workspace with four small command-line tools. Each lab pairs a useful defensive task with one Rust security lesson, and each has tests you can extend.

## ⚙️ Function

Provides an SSH log triage tool, an entropy and header inspector, a loopback listener audit and an integrity manifest tool, each with tests, plus supply-chain and CI checks for the workspace.

## 🏆 Goal

Practice safe parsing, bounded input and clear error handling on tools small enough to read in full.

## 📋 When To Use

- Learning Rust through defensive tasks
- Extending a small tested tool
- Wanting the language basics first: read [Rust Fundamentals For Security](../rust-fundamentals-for-security.md)

## 📑 Table Of Contents

- [Lab Overview](#-lab-overview)
- [Setup](#-setup)
- [Lab 1: SSH Log Triage](#-lab-1-ssh-log-triage)
- [Lab 2: Entropy & Header Inspector](#-lab-2-entropy--header-inspector)
- [Lab 3: Loopback Listener Audit](#-lab-3-loopback-listener-audit)
- [Lab 4: Integrity Manifest](#-lab-4-integrity-manifest)
- [Cleanup](#-cleanup)
- [Supply-Chain Checks](#-supply-chain-checks)
- [Continuous Integration](#-continuous-integration)
- [Verification Record](#-verification-record)
- [See Also](#-see-also)

<a id="lab-overview"></a>
## 🧭 Lab Overview

| Lab | Tool | Security Task | Rust Lesson | Dependencies |
|---|---|---|---|---|
| [1](#lab-1-ssh-log-triage) | `log-triage` | Find SSH brute-force bursts and logins that succeed after them | Slice patterns, strict parsing, escaping untrusted output | `std` only |
| [2](#lab-2-entropy--header-inspector) | `entropy-inspector` | Identify file type, parse PE/ELF headers, map entropy | Panic-free, bounds-checked binary parsing | `std` only |
| [3](#lab-3-loopback-listener-audit) | `loopback-port-check` | List services listening on your own machine | Scoped design, timeouts, scoped threads | `std` only |
| [4](#lab-4-integrity-manifest) | `integrity-manifest` | Hash a folder and detect changed, missing or added files | Streaming I/O, path-traversal defense, symlink handling | `sha2` |

<a id="setup"></a>
## 🚀 Setup

```bash
cd Rust/labs
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
```

From the repository root, `make rust-labs` runs the same three checks.

```text
Rust/labs/
├── Cargo.toml          # workspace: shared version, edition, lints, release profile
├── Cargo.lock          # exact dependency versions and checksums (committed)
├── clippy.toml         # allows unwrap/expect inside tests only
├── deny.toml           # cargo-deny policy: licenses, sources, bans
├── fixtures/
│   └── synthetic-ssh-auth.txt
└── crates/
    ├── log-triage/
    ├── entropy-inspector/
    ├── loopback-port-check/
    └── integrity-manifest/
```

The workspace forbids `unsafe` code, warns on `unwrap()`/`expect()` outside tests, and keeps integer-overflow checks in release builds. [Cargo, Crates & Supply-Chain Security](../cargo-crates-and-supply-chain.md#anatomy-of-a-security-minded-workspace) explains each setting.

> [!TIP]
> On Windows, linking can fail with `LNK1104: cannot open file ... .rlib` when the repository sits in a deeply nested folder, because the build paths become too long. Point Cargo at a short build folder, for example `$env:CARGO_TARGET_DIR = "C:\rt"` in PowerShell, or clone the repository closer to the drive root.

<a id="lab-1-ssh-log-triage"></a>
## 🧪 Lab 1: SSH Log Triage

**Goal:** turn an OpenSSH authentication log into two findings: bursts of failed logins from one address, and a successful login from an address that just had such a burst (a likely guessed password).

```bash
cargo run -q -p log-triage -- fixtures/synthetic-ssh-auth.txt
```

```text
Parsed 18 login events; ignored 2 other lines; rejected 2 lines.
  line 21: invalid source address
  line 22: invalid or unsupported timestamp
BURST   192.0.2.10  peak 6 failures/60s, 6 total, users: admin, deploy, oracle, root, test
BURST   2001:db8::25  peak 5 failures/60s, 5 total, users: pi, root, ubuntu
SUCCESS 192.0.2.10  user deploy logged in after 6 failures (line 8)
```

The exit code is `1` when there are findings, `0` when there are none and `2` for usage or I/O errors, so the tool can gate a script. The fixture deliberately contains a bad IP address (`192.0.2.300`) and an impossible date (`2026-11-31`); both are reported and skipped, not crashed on.

`--json` prints one JSON object for a SIEM or `jq` (Unix timestamps):

```json
{"bursts":[{"source":"192.0.2.10","total_failures":6,"peak_in_window":6,"first_failure":1796032801,"last_failure":1796032833,"users":["admin","deploy","oracle","root","test"]},{"source":"2001:db8::25","total_failures":5,"peak_in_window":5,"first_failure":1796033702,"last_failure":1796033730,"users":["pi","root","ubuntu"]}],"suspicious_successes":[{"source":"192.0.2.10","user":"deploy","timestamp":1796032841,"line":8,"prior_failures":6}]}
```

A slow attacker stays under the default 5-failures-per-60-seconds rule. Widening the window exposes `203.0.113.5`, which made one guess every three minutes before getting in:

```bash
cargo run -q -p log-triage -- --threshold 3 --window 600 fixtures/synthetic-ssh-auth.txt
```

```text
BURST   203.0.113.5  peak 4 failures/600s, 4 total, users: backup
SUCCESS 203.0.113.5  user backup logged in after 4 failures (line 14)
```

(Only the two new lines are shown; the earlier findings are still reported.)

**How it works:**

- `parse_line` matches the accepted grammar with **slice patterns** such as `["Failed", "password", "for", "invalid", "user", tail @ ..]`; any other shape is ignored instead of half-parsed.
- `parse_rfc3339_utc` accepts exactly `YYYY-MM-DDTHH:MM:SSZ` and rejects impossible dates by calendar arithmetic, not by trusting the input.
- `analyze` sorts events by time and keeps a `VecDeque` per source address as a sliding window.
- Usernames are attacker-controlled, so `sanitize_for_terminal` and `json_escape` escape control characters before printing (log-injection defense, see [Output Encoding](../secure-rust-development.md#output-encoding--log-injection)).
- Input lines are read as bytes and converted with `String::from_utf8_lossy`, so invalid UTF-8 cannot stop the run.

**Exercises:**

1. Pipe a log on standard input: `cat fixtures/synthetic-ssh-auth.txt | cargo run -q -p log-triage -- -`.
2. Add a third finding: one address trying many *different* usernames (password spraying), and a unit test for it.
3. Support the classic syslog timestamp (`Nov 30 10:00:01`) and decide how to handle the missing year.
4. Add a line with an ANSI escape sequence in the username and confirm the output shows it escaped.

<a id="lab-2-entropy--header-inspector"></a>
## 🧪 Lab 2: Entropy & Header Inspector

**Goal:** first-pass static triage of an unknown file without executing it: what type is it, what do its headers claim, and which regions look compressed or encrypted?

```bash
cargo run -q -p entropy-inspector -- fixtures/synthetic-ssh-auth.txt
cargo build --release -p log-triage
cargo run -q -p entropy-inspector -- --block-size 16384 target/release/log-triage.exe
```

On Windows, inspecting the lab's own release build produced (paths shortened):

```text
File:     target/release/log-triage.exe
Size:     250368 bytes
Type:     PE/MZ executable
PE:       machine x86-64 (AMD64) (0x8664), 5 sections, e_lfanew 0xe8, TimeDateStamp 1796452001
Entropy:  6.441 bits/byte overall
Blocks:   16 x 16384 bytes, 0 at or above 7.2 bits/byte
       0 |############****|
```

The plain-text fixture scored 4.761 bits per byte. On Linux or macOS, drop `.exe`; the tool reports ELF fields (class, byte order, type, machine) instead of PE fields.

The strip uses a space for the lowest entropy, then `.:-=+*#%@` up to the highest, one character per block. Code and data sit around 5–6.5 bits per byte; values near 8 suggest compressed or encrypted content, which in an executable can mean a packer. High entropy is a triage hint, not a verdict: ZIP, PNG and JPEG files are legitimately high-entropy.

**How it works:**

- `identify` checks magic bytes for PE, ELF, Mach-O, ZIP, PDF, PNG and gzip.
- Every header read goes through `read_array::<N>(data, offset)`, which uses `checked_add` and `slice::get`. A truncated file or a hostile `e_lfanew` value returns a `HeaderError` instead of panicking or reading out of bounds.
- The crate enables `clippy::indexing_slicing` and `clippy::arithmetic_side_effects`, so a direct `data[i]` or unchecked `+` fails the lint check.
- A test runs 5,000 pseudo-random buffers through both parsers to show they never panic, and the CLI reads at most 64 MiB (`--max-bytes`) so a huge file cannot exhaust memory.

**Exercises:**

1. Inspect a ZIP file and a PNG and compare their entropy with an executable.
2. In an isolated lab VM, pack a copy of your own build with a packer such as UPX and compare the strips.
3. Parse the PE section table and print per-section entropy (follow the `read_array` pattern).
4. Write a fuzz target for `parse_pe` and `parse_elf` ([example](../secure-rust-development.md#testing-fuzzing--verification)).

<a id="lab-3-loopback-listener-audit"></a>
## 🧪 Lab 3: Loopback Listener Audit

**Goal:** find services listening on your own machine, a common way to spot forgotten development servers, databases and agents.

```bash
cargo run -q -p loopback-port-check
cargo run -q -p loopback-port-check -- --ports 8000-8100 --timeout-ms 200
cargo run -q -p loopback-port-check -- --ipv6
```

Without `--ports` it checks 16 commonly exposed ports (SSH, HTTP, databases, Elasticsearch, Ollama and others). This run used a test listener on 127.0.0.1:8765:

```text
Loopback check of 127.0.0.1, 2 ports, timeout 300ms
   8765/tcp  open
1 open; 1 not listening or no response.
Next: identify the owning process and confirm each listener is expected and bound to the intended interface.
```

The same port checked with `--ipv6` reported `0 open`, because the test listener was bound to IPv4 only. Check both address families.

The tool is **scoped by design**: it has no target option, and the library refuses any non-loopback address before opening a socket. Bad input fails fast with exit code 2:

```text
$ loopback-port-check --ports 0
invalid port "0": use 1-65535
$ loopback-port-check --ports 1-5000
more than 1024 ports requested
$ loopback-port-check --ports 80-22
range 80-22 is reversed
$ loopback-port-check --target 10.0.0.1
unexpected argument: --target
```

**How it works:**

- `parse_ports` accepts lists and ranges (`22,80,8000-8100`), removes duplicates with a `BTreeSet`, and caps the count.
- `check_ports` returns `ScopeError::NotLoopback` for any address that is not loopback, so a future change to the CLI cannot quietly turn it into a network scanner.
- `TcpStream::connect_timeout` with a short timeout, spread across worker threads using `std::thread::scope` (scoped threads can borrow the port list safely).
- Results distinguish `open`, closed, no response and errors such as "permission denied", which some operating systems return for reserved ports.

**Exercises:**

1. Compare the results with the operating system's own view: `ss -tlnp` (Linux) or `Get-NetTCPConnection -State Listen` (PowerShell). Services bound only to a LAN address do not appear on loopback.
2. For each open port, find the owning process and decide whether it should be running.
3. Add a `--json` flag and a test for it.

To scan anything other than your own machine, use the guide's authorized network testing material instead, such as the [Network Audit Playbook](../../../PlayBooks/NetworkAuditPlayBook.md).

<a id="lab-4-integrity-manifest"></a>
## 🧪 Lab 4: Integrity Manifest

**Goal:** record SHA-256 hashes for every file in a folder (evidence, configuration, a release), then detect later changes.

```bash
cargo run -q -p integrity-manifest -- create evidence --output evidence.sha256
cargo run -q -p integrity-manifest -- verify evidence evidence.sha256
```

A tamper demonstration on a copy of the fixture folder, with a notes file added:

```text
$ integrity-manifest create evidence --output evidence.sha256
wrote 2 entries to evidence.sha256
$ cat evidence.sha256
fd7af1934c3e29cb11bfa69ff5c103acff8682d8fbcd59ac7a6ae985a6254627  case-notes.txt
85507765aae6cb2565b4f36adf85c233ef3e02beb46e78701b061ebf0ad6a96d  synthetic-ssh-auth.txt
$ integrity-manifest create evidence --output evidence.sha256
cannot create evidence.sha256: The file exists. (os error 80)
$ integrity-manifest verify evidence evidence.sha256
2 matched, 0 changed, 0 missing, 0 unexpected

# append a line to the log, delete case-notes.txt, add dropper.txt
$ integrity-manifest verify evidence evidence.sha256
CHANGED     synthetic-ssh-auth.txt
MISSING     case-notes.txt
UNEXPECTED  dropper.txt
0 matched, 1 changed, 1 missing, 1 unexpected
```

`verify` exits with `1` when anything differs. The manifest uses the same format as GNU `sha256sum`, so `sha256sum -c evidence.sha256`, run inside the folder, also verifies it; this was confirmed with GNU coreutils under WSL.

**How it works:**

- Files are hashed in 64 KiB chunks, so large evidence files never have to fit in memory.
- The folder walk uses `symlink_metadata` and an explicit stack (no recursion). It skips symlinks and special files and reports what it skipped.
- `create --output` opens the file with `create_new(true)`, so an existing manifest is never silently replaced.
- `parse_manifest` treats the manifest as untrusted: `is_safe_relative_path` rejects absolute paths, `..` and `.` components, empty components, NUL bytes and `:` (Windows drive letters and alternate data streams). Duplicate entries are an error.
- `verify` refuses to follow a path through a symlinked folder, so a planted link cannot make it hash files outside the folder.

**Exercises:**

1. Change the hash to BLAKE3 or SHA-512 and compare speed on a large folder.
2. Add a header with the collector's name, time and tool version, keeping `sha256sum` compatibility (lines starting with `#` are a common convention, but check your tools).
3. Add a `--json` report and fill in the [evidence & chain-of-custody template](../../../Templates/evidence-and-chain-of-custody.md) from it.

> [!WARNING]
> A matching hash shows the bytes did not change since the manifest was made. It does not prove who made the manifest or when. Store manifests separately from the data, and sign them or record them in your case notes.

<a id="cleanup"></a>
## 🧹 Cleanup

The labs change no system settings and leave no process running. What they leave behind:

- **Build output:** `target/` inside `Rust/labs/` (or the folder you set with `CARGO_TARGET_DIR`), often several hundred MB. `.gitignore` keeps it out of commits, and `cargo clean` removes it.
- **Lab 3:** stop any test listener you started to try the tool.
- **Lab 4:** the folder copy and the `.sha256` manifest you created. `.gitignore` does not cover them, so `git status` shows them as untracked. Delete them unless they have become part of a real case record.

```bash
cargo clean
git status --short
```

<a id="supply-chain-checks"></a>
## 📦 Supply-Chain Checks

The labs have nine third-party crates in total, all brought in by `sha2`. Check them the way you would check a real project:

```bash
cargo install --locked cargo-audit cargo-deny
cargo audit
cargo deny check
```

The [deny.toml](./deny.toml) policy and the recorded results are explained in [Cargo, Crates & Supply-Chain Security](../cargo-crates-and-supply-chain.md#hands-on-auditing-the-lab-workspace). Dependabot is configured to propose updates for this folder.

<a id="continuous-integration"></a>
## 🤖 Continuous Integration

The [Rust labs workflow](../../../.github/workflows/rust-labs.yml) runs formatting, Clippy and tests on Ubuntu whenever files under `Rust/labs/` change. It uses read-only repository permissions, a checkout action pinned to a full commit SHA, `persist-credentials: false`, and `--locked`/`--offline` builds after a single `cargo fetch`.

<a id="verification-record"></a>
## ✅ Verification Record

| Check | Result |
|---|---|
| Date & platform | December 4, 2026; Windows 11; Rust 1.100.1 (`rustc` commit `20ddd017`), Cargo 1.100.1 |
| `cargo test --workspace --locked` | 25 tests passed (log-triage 7 unit + 4 integration, entropy-inspector 7, loopback-port-check 4, integrity-manifest 3) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | No warnings |
| `cargo fmt --all --check` | Clean |
| `cargo audit` (0.23.0) | 1,617 advisories loaded; 13 lockfile packages scanned; no vulnerabilities |
| `cargo deny check licenses bans sources` (0.22.3) | `bans ok, licenses ok, sources ok` (advisories checked with cargo-audit; see the supply-chain guide) |
| CLI runs | Outputs on this page were captured from release builds on the date above |
| `sha256sum -c` compatibility | Verified with GNU coreutils in WSL (Ubuntu 22.04) |
| Rust code in the guides | Every runnable block compiled and ran with its assertions; the "does not compile" example fails with `E0382`; the fuzz target was not built (it needs cargo-fuzz and nightly) |
| Not yet verified | The GitHub Actions workflow on Linux; macOS; the `#[cfg(unix)]` symlink test in integrity-manifest (it runs on Linux CI, not on Windows) |

## 📎 See Also

- [Rust For Cybersecurity](../README.md)
- [Rust Fundamentals For Security](../rust-fundamentals-for-security.md)
- [Cargo, Crates & Supply-Chain Security](../cargo-crates-and-supply-chain.md)

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /section-footer -->
