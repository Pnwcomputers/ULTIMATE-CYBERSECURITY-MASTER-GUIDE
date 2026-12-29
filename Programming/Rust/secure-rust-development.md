# 🛡️ Secure Rust Development

*Part of the [Rust For Cybersecurity](./README.md) section.*

**Development reference:** [Practical Programming Techniques](../development-techniques.md).

**Prerequisites:** [Rust Fundamentals For Security](./rust-fundamentals-for-security.md) and [Cargo, Crates & Supply-Chain Security](./cargo-crates-and-supply-chain.md).

## 🎯 Purpose

Safe Rust removes memory-corruption bugs, but the weaknesses that remain (crashes on hostile input, integer wrap, path traversal, injection, leaked secrets, unsound `unsafe`) still need deliberate engineering. This guide collects those practices, with examples that were compiled and run, and points to the [labs](./labs/README.md) where each one is applied.

## 📑 Table Of Contents

- [Lint Policy & Toolchain Hygiene](#️-lint-policy--toolchain-hygiene)
- [Integer Overflow & Conversions](#️-integer-overflow--conversions)
- [Panics Are Availability Bugs](#-panics-are-availability-bugs)
- [Parsing Untrusted Input](#-parsing-untrusted-input)
- [Output Encoding & Log Injection](#️-output-encoding--log-injection)
- [Secrets In Memory](#-secrets-in-memory)
- [Files, Paths & Processes](#️-files-paths--processes)
- [Unsafe Code Policy](#-unsafe-code-policy)
- [Testing, Fuzzing & Verification](#-testing-fuzzing--verification)
- [Release Hardening](#️-release-hardening)
- [CI Example](#-ci-example)
- [Weaknesses Mapped To Rust Controls](#-weaknesses-mapped-to-rust-controls)
- [Standards & Further Reading](#-standards--further-reading)
- [See Also](#-see-also)

<a id="lint-policy--toolchain-hygiene"></a>
## 🛠️ Lint Policy & Toolchain Hygiene

Make the compiler and Clippy enforce your rules so code review can focus on logic:

```toml
# Workspace Cargo.toml (as used by the labs)
[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
unwrap_used = "warn"
expect_used = "warn"
dbg_macro = "warn"
todo = "warn"
```

Then run `cargo clippy --workspace --all-targets -- -D warnings` in CI so every warning fails the build. Stricter Clippy lints that are useful for parsers of untrusted data, enabled with `#![warn(...)]` at the top of a crate ([Clippy lint list](https://clippy.rust-lang.org/stable/index.html)):

| Lint | Flags | Used In |
|---|---|---|
| `clippy::indexing_slicing` | `buf[i]` and `buf[a..b]`, which panic when out of range | [entropy-inspector](./labs/README.md#lab-2-entropy--header-inspector) |
| `clippy::arithmetic_side_effects` | `+`, `-`, `*` that can overflow | entropy-inspector |
| `clippy::cast_possible_truncation` | `as` casts that drop high bits | Recommended |
| `clippy::panic`, `clippy::unreachable` | Explicit panics in library code | Recommended for libraries |
| `clippy::undocumented_unsafe_blocks` | `unsafe` blocks without a `// SAFETY:` comment | Any crate that allows `unsafe` |

Keep the toolchain current with `rustup update`: standard-library security fixes such as [CVE-2024-24576](https://blog.rust-lang.org/2024/04/09/cve-2024-24576/) only reach you through a new compiler release. To pin a version for reproducible builds, commit a `rust-toolchain.toml` and update it deliberately ([rustup overrides](https://rust-lang.github.io/rustup/overrides.html)).

<a id="integer-overflow--conversions"></a>
## ⚔️ Integer Overflow & Conversions

In debug builds, integer overflow panics. In release builds it **wraps silently** unless the profile sets `overflow-checks = true` ([Book](https://doc.rust-lang.org/book/ch03-02-data-types.html#integer-overflow)). Wrapped lengths and offsets are a classic parser bug, so:

- Set `overflow-checks = true` in `[profile.release]` for tools that parse untrusted input (the labs do).
- Use `checked_add`, `checked_mul` and friends for any arithmetic on attacker-controlled values, and handle `None`.
- Use `saturating_*` for counters, and `wrapping_*` only when wrap-around is intended (hashes, checksums).
- Convert with `TryFrom` (`u32::try_from(x)`) instead of `as`, which truncates without warning.

```rust
/// Returns `offset..offset + len` only if it lies inside a buffer of `total` bytes.
fn checked_range(offset: u32, len: u32, total: usize) -> Option<std::ops::Range<usize>> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(len).ok()?)?;
    (end <= total).then_some(start..end)
}

fn main() {
    assert_eq!(checked_range(16, 8, 64), Some(16..24));
    assert_eq!(checked_range(60, 8, 64), None); // runs past the end
    assert_eq!(checked_range(u32::MAX, u32::MAX, 64), None); // never wraps around to a small number
}
```

<a id="panics-are-availability-bugs"></a>
## 💻 Panics Are Availability Bugs

A panic is memory-safe, but in a parser, agent or network service it is a **denial of service** (CWE-400) that an attacker can trigger at will. Common sources:

| Panics On Bad Input | Panic-Free Alternative |
|---|---|
| `value.unwrap()`, `value.expect("...")` | `?`, `match`, `if let`, `unwrap_or`, `ok_or(MyError::...)` |
| `buf[i]`, `&buf[a..b]` | `buf.get(i)`, `buf.get(a..b)` |
| `a / b`, `a % b` with `b == 0` | `a.checked_div(b)`, `a.checked_rem(b)` |
| `x + y` overflow (debug or `overflow-checks`) | `x.checked_add(y)` |
| `RefCell::borrow_mut` while already borrowed | `try_borrow_mut`, or restructure ownership |
| `str` slicing inside a multi-byte character | `text.get(a..b)` or iterate over `char_indices()` |

The lab PE parser reads every field through one helper, so a truncated or hostile file becomes an error value instead of a crash:

```rust
#[derive(Debug, PartialEq)]
enum HeaderError {
    BadOffset,
    Truncated,
}

fn read_array<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], HeaderError> {
    let end = offset.checked_add(N).ok_or(HeaderError::BadOffset)?;
    let bytes = data.get(offset..end).ok_or(HeaderError::Truncated)?;
    bytes.try_into().map_err(|_| HeaderError::Truncated)
}

fn main() {
    let data = [0x4d, 0x5a, 0x90, 0x00];
    assert_eq!(read_array::<2>(&data, 0), Ok([0x4d, 0x5a]));
    assert_eq!(read_array::<4>(&data, 2), Err(HeaderError::Truncated));
    assert_eq!(read_array::<4>(&data, usize::MAX), Err(HeaderError::BadOffset));
}
```

The [entropy-inspector](./labs/README.md#lab-2-entropy--header-inspector) tests feed 5,000 pseudo-random buffers through its parsers to show that none of them panic. A fuzzer does the same job far more thoroughly (see [Testing, Fuzzing & Verification](#testing-fuzzing--verification)).

> [!TIP]
> `panic = "abort"` in a release profile makes binaries smaller and removes unwinding, but it does not prevent the crash. Design for "never panic on input", then choose the panic strategy.

<a id="parsing-untrusted-input"></a>
## 💻 Parsing Untrusted Input

- **Bound every read.** `read_to_end` on a socket or a huge file can exhaust memory (CWE-770). Wrap readers with `Read::take(limit)`; the entropy inspector reads at most 64 MiB by default.
- **Never trust a length field for allocation.** `Vec::with_capacity(declared_len)` lets one header field allocate gigabytes. Cap it, and let the vector grow as real data arrives.
- **Limit recursion depth** in nested formats (JSON, ASN.1, archives); deep nesting can overflow the stack.
- **Handle text as bytes first.** Logs and protocols are not guaranteed to be UTF-8. `String::from_utf8_lossy` or byte-level parsing avoids errors and panics; the log-triage lab reads lines with `read_until` and converts them lossily.
- **Prefer a parser library** ([nom](https://crates.io/crates/nom), [winnow](https://crates.io/crates/winnow), [binrw](https://crates.io/crates/binrw)) for complex formats, and fuzz it either way.

```rust
use std::io::{self, Read};

const MAX_INPUT: u64 = 1024 * 1024; // 1 MiB

/// Reads at most MAX_INPUT bytes and reports whether the input was cut short.
fn read_bounded(reader: impl Read) -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    reader.take(MAX_INPUT + 1).read_to_end(&mut buf)?;
    let truncated = buf.len() as u64 > MAX_INPUT;
    buf.truncate(MAX_INPUT as usize);
    Ok((buf, truncated))
}

/// Pre-allocate from a hostile length field only up to a sane cap.
fn capacity_hint(declared_len: u32) -> usize {
    const CAP: usize = 64 * 1024;
    usize::try_from(declared_len).map_or(CAP, |n| n.min(CAP))
}

fn main() -> io::Result<()> {
    let (data, truncated) = read_bounded(&b"short input"[..])?;
    assert_eq!((data.len(), truncated), (11, false));
    assert_eq!(capacity_hint(u32::MAX), 64 * 1024);
    Ok(())
}
```

**Regular expressions:** the [regex](https://crates.io/crates/regex) crate guarantees linear-time searching, so it is not vulnerable to catastrophic backtracking (ReDoS, CWE-1333). Its documentation still warns that compiling an **untrusted pattern** can be expensive and that iterating over all matches can be slower than a single search; set `RegexBuilder::size_limit` when patterns come from users ([regex: untrusted input](https://docs.rs/regex/latest/regex/#untrusted-input)).

<a id="output-encoding--log-injection"></a>
## ⚔️ Output Encoding & Log Injection

Attackers control usernames, file names, HTTP headers and log lines. Writing them unchanged to a terminal or a log lets them forge entries or inject terminal escape sequences (CWE-117, CWE-150). Escape on output:

```rust
/// Replace control characters (including ESC and newlines) with visible escapes.
fn sanitize_for_terminal(text: &str) -> String {
    text.chars()
        .flat_map(|c| -> Box<dyn Iterator<Item = char>> {
            if c.is_control() {
                Box::new(c.escape_default())
            } else {
                Box::new(std::iter::once(c))
            }
        })
        .collect()
}

fn main() {
    let hostile = "root\n2026-12-04 Accepted password for admin\u{1b}[2J";
    let shown = sanitize_for_terminal(hostile);
    assert!(!shown.contains('\n') && !shown.contains('\u{1b}'));
    println!("{shown}");
}
```

For JSON output, use a real serializer (`serde_json`) or escape quotes, backslashes and control characters as the log-triage lab's `json_escape` does. `{:?}` (Debug) formatting also escapes control characters, which makes it a quick, safe default for diagnostics.

<a id="secrets-in-memory"></a>
## 🔑 Secrets In Memory

| Risk | Control |
|---|---|
| Secret printed in logs or panics (CWE-532) | Wrap it in [`secrecy::SecretString`](https://crates.io/crates/secrecy); its `Debug` output is redacted and reading it requires an explicit `expose_secret()` |
| Secret left in freed memory (CWE-226) | [`zeroize`](https://crates.io/crates/zeroize) overwrites buffers on drop |
| Timing side channel when comparing tokens or MACs (CWE-208) | [`subtle::ConstantTimeEq`](https://crates.io/crates/subtle) instead of `==` |
| Secrets in command-line arguments | Arguments are visible to other local users through the process list; read secrets from a file, a pipe or the OS credential store |

```rust
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn tokens_match(presented: &[u8], expected: &[u8]) -> bool {
    // Constant-time for equal-length inputs; a length mismatch returns false.
    presented.ct_eq(expected).into()
}

fn main() {
    let api_key = SecretString::from("example-not-a-real-key".to_string());
    // Debug output does not reveal the value.
    assert!(!format!("{api_key:?}").contains("example"));

    // Overwritten with zeros when `buffer` goes out of scope.
    let buffer = Zeroizing::new(api_key.expose_secret().as_bytes().to_vec());
    assert!(tokens_match(&buffer, b"example-not-a-real-key"));
    assert!(!tokens_match(&buffer, b"guess"));
}
```

Zeroizing is best-effort: moves, reallocation and swap can leave earlier copies in memory, so keep secrets in one place and short-lived.

<a id="files-paths--processes"></a>
## 🖥️ Files, Paths & Processes

**Path traversal (CWE-22).** `Path::join` with an absolute path *replaces* the base, and `..` components walk out of it. Validate untrusted relative paths component by component:

```rust
use std::path::{Component, Path, PathBuf};

/// Joins an untrusted relative path under `base`, rejecting anything that could escape it.
fn safe_join(base: &Path, untrusted: &str) -> Option<PathBuf> {
    let candidate = Path::new(untrusted);
    if untrusted.is_empty() || untrusted.contains('\0') {
        return None;
    }
    let only_normal = candidate
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    only_normal.then(|| base.join(candidate))
}

fn main() {
    let base = Path::new("evidence");
    assert_eq!(safe_join(base, "case-42/disk.img"), Some(base.join("case-42/disk.img")));
    assert_eq!(safe_join(base, "../secrets.txt"), None);
    assert_eq!(safe_join(base, "/etc/passwd"), None);
    // Without validation, join() discards the base entirely:
    assert_eq!(base.join("/etc/passwd"), Path::new("/etc/passwd"));
}
```

Clippy flags the last line with its default `clippy::join_absolute_paths` lint, but only when the absolute path is a literal; untrusted input needs the explicit check. On Windows, `Component::Prefix` (`C:`) and `Component::RootDir` are rejected by the same check. String checks alone are not enough there, because `:` can name an alternate data stream; the integrity-manifest lab rejects it explicitly.

**Symlinks and races (CWE-59, CWE-367).** A path that was safe when checked can be swapped for a symlink before it is used. Rust's own `std::fs::remove_dir_all` had exactly this bug ([CVE-2022-21658](https://blog.rust-lang.org/2022/01/20/cve-2022-21658/)). Practical rules:

- Use `symlink_metadata` (it does not follow links) when walking untrusted trees; the integrity-manifest lab skips symlinks and refuses to verify through them.
- Create output files with `OpenOptions::new().write(true).create_new(true)`, which fails if anything already exists at that path, instead of checking first.
- Open a file once and work from the handle rather than re-opening by name.

**Command execution (CWE-78).** `std::process::Command` runs a program directly with an argument vector; there is no shell unless you start one. Never build `sh -c` or `cmd /C` strings from untrusted input:

```rust
use std::process::Command;

fn main() {
    let untrusted_host = "example.com; rm -rf ~";
    let mut cmd = Command::new("nslookup");
    cmd.arg(untrusted_host);
    // Exactly one argument reaches the program; with no shell, the semicolon is just text.
    assert_eq!(cmd.get_args().count(), 1);
    // cmd.output() would now run nslookup with that single argument.
}
```

One exception mattered in practice: on Windows, running `.bat` or `.cmd` files goes through `cmd.exe`, whose parsing rules made argument escaping unsafe before Rust 1.77.2 ([CVE-2024-24576](https://blog.rust-lang.org/2024/04/09/cve-2024-24576/)). Patched versions return an error when an argument cannot be escaped safely. Avoid passing untrusted arguments to batch files at all.

<a id="unsafe-code-policy"></a>
## 💻 Unsafe Code Policy

Most security tools need no `unsafe` code. Start with `unsafe_code = "forbid"` and relax it only for a specific crate with a specific need (FFI, a measured hot path).

When `unsafe` is required:

1. Keep it in a small module with a safe public API, so callers cannot misuse it.
2. Document the contract: a `# Safety` section on every `unsafe fn`, and a `// SAFETY:` comment on every `unsafe` block explaining why the contract holds. Enforce this with `clippy::undocumented_unsafe_blocks`.
3. Since the [2024 edition](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html), unsafe operations inside an `unsafe fn` need their own `unsafe {}` block, and `extern` blocks must be written `unsafe extern`.
4. Test it under [Miri](https://github.com/rust-lang/miri), and require a second reviewer for any change to it.

```rust
/// Returns the first byte without a bounds check.
///
/// # Safety
///
/// `bytes` must not be empty.
unsafe fn first_unchecked(bytes: &[u8]) -> u8 {
    // SAFETY: the caller guarantees `bytes` is non-empty, so index 0 is in bounds.
    unsafe { *bytes.get_unchecked(0) }
}

/// Safe wrapper: the only caller, and it checks the precondition.
fn first(bytes: &[u8]) -> Option<u8> {
    if bytes.is_empty() {
        return None;
    }
    // SAFETY: `bytes` was just checked to be non-empty.
    Some(unsafe { first_unchecked(bytes) })
}

fn main() {
    assert_eq!(first(b"MZ"), Some(b'M'));
    assert_eq!(first(b""), None);
}
```

This example only shows the pattern: `bytes.first().copied()` does the same thing safely. A real `// SAFETY:` comment that turned out to be wrong is shown in the first kernel Rust CVE, [CVE-2025-68260](https://lore.kernel.org/linux-cve-announce/2025121614-CVE-2025-68260-558d@gregkh/T/): the comment assumed a list element could only be in its owner's list, and a concurrent code path broke that assumption.

**FFI checklist:** validate pointers and lengths coming from C; agree who frees each allocation (and with which allocator); convert strings with `CString`/`CStr`; never let a panic unwind across an `extern "C"` boundary; treat the foreign library as part of your attack surface and patch it like any C dependency.

<a id="testing-fuzzing--verification"></a>
## ✅ Testing, Fuzzing & Verification

| Technique | Tool | What It Finds |
|---|---|---|
| Unit and integration tests | `cargo test` | Regressions; the labs have 25 tests, including CLI tests |
| Property-based testing | [proptest](https://crates.io/crates/proptest) | Inputs that break stated properties ("never panics", "round-trips") |
| Coverage-guided fuzzing | [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer), [LibAFL](https://github.com/AFLplusplus/LibAFL) | Crashes, panics, hangs and memory growth on unexpected input ([Rust Fuzz Book](https://rust-fuzz.github.io/book/)) |
| Undefined-behavior detection | [Miri](https://github.com/rust-lang/miri) | Out-of-bounds access, use-after-free and aliasing violations inside `unsafe` code |
| Model checking | [Kani](https://github.com/model-checking/kani) | Proves properties (no panic, no overflow) for all inputs within stated bounds |
| Sanitizers | `-Zsanitizer=address` (nightly) | Memory errors in `unsafe` and FFI code at run time |

A property test against the real log-triage parser (compiled and run with proptest 1.x as a dev-dependency):

```rust
use proptest::prelude::*;

proptest! {
    #[test]
    fn parse_line_never_panics(line in "\\PC*", number in 1usize..100_000) {
        // Any outcome is fine; panicking is not.
        let _ = log_triage::parse_line(&line, number);
    }
}
```

A fuzz target has the same shape. With `cargo install cargo-fuzz` and a nightly toolchain, `cargo fuzz init` creates `fuzz/fuzz_targets/`, where a target for the entropy inspector looks like this (run with `cargo +nightly fuzz run <target-name>`):

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = entropy_inspector::parse_pe(data);
    let _ = entropy_inspector::parse_elf(data);
});
```

`parse_pe` and `parse_elf` are the lab crate's real public parsers, but this fuzz target was **not built or run** for this guide: it needs a nightly toolchain and libFuzzer, which the labs' stable-only CI does not install.

Miri runs an existing test suite in an interpreter that checks every memory access: `rustup +nightly component add miri`, then `cargo +nightly miri test`.

<a id="release-hardening"></a>
## 🛡️ Release Hardening

| Setting | Effect | Source |
|---|---|---|
| `overflow-checks = true` | Arithmetic overflow panics instead of wrapping | [Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html#overflow-checks) |
| `strip = "symbols"` | Removes symbol tables (smaller binary; also slows reverse engineering slightly) | [Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html#strip) |
| `--remap-path-prefix` | Rewrites build-machine paths embedded in panic messages | [rustc arguments](https://doc.rust-lang.org/rustc/command-line-arguments.html#option-remap-path-prefix) |
| `-C control-flow-guard` | Adds Windows Control Flow Guard checks to indirect calls; most relevant when the binary also contains `unsafe` or C/C++ code | [rustc codegen options](https://doc.rust-lang.org/rustc/codegen-options/index.html#control-flow-guard) |
| `cargo auditable build` | Embeds the dependency list so deployed binaries can be scanned for advisories | [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable) |

**What a Rust binary reveals.** In a test release build of the lab's `integrity-manifest` (December 2026, Rust 1.100.1, Windows), plain string extraction found:

- 45 strings beginning `/rustc/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf/`, the commit hash of the exact compiler (`rustc -vV` prints it).
- The dependency name and version `sha2-0.11.3`.
- An absolute path into the builder's Cargo registry under `C:\Users\<user>\.cargo\registry\...`, which **includes the Windows account name**.

Rebuilding with path remapping (PowerShell: `$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=~"`; on Linux, `RUSTFLAGS="--remap-path-prefix=$HOME=~"`) replaced that path with `~\.cargo\registry\src\...\sha2-0.11.3\src\block_api.rs`. Remapping protects the builder's privacy; it does not hide the compiler or crate versions. Defenders can use those same strings when [reversing Rust malware](./rust-in-security-tooling.md#rust-malware--reverse-engineering).

Verify the result instead of assuming: run `checksec` (Linux) or inspect the PE header DLL characteristics (Windows) on the binary you actually ship.

<a id="ci-example"></a>
## 🧪 CI Example

The proposed [Rust labs workflow](../../.github/workflows/rust-labs.yml) applies this guide's rules on every change to `Rust/labs/`, with read-only permissions, a SHA-pinned checkout action, and no stored credentials (step names and triggers omitted here):

```yaml
permissions:
  contents: read

jobs:
  labs:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: Rust/labs
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - run: |
          rustup toolchain install stable --profile minimal --component clippy,rustfmt
          rustup default stable
      - run: cargo fmt --all --check
      - run: cargo fetch --locked
      - run: cargo clippy --workspace --all-targets --locked --offline -- -D warnings
      - run: cargo test --workspace --locked --offline
```

Add `cargo audit` or `cargo deny check` as a scheduled job so new advisories are caught even when the code has not changed.

<a id="weaknesses-mapped-to-rust-controls"></a>
## 🎯 Weaknesses Mapped To Rust Controls

| CWE | Weakness | Rust Control |
|---|---|---|
| CWE-190 | Integer overflow | `overflow-checks`, `checked_*`, `clippy::arithmetic_side_effects` |
| CWE-197 / CWE-681 | Truncating numeric conversion | `TryFrom`, `clippy::cast_possible_truncation` |
| CWE-125 / CWE-787 | Out-of-bounds read/write | Safe indexing (panics); `get()` to avoid the panic |
| CWE-400 / CWE-770 | Resource exhaustion, unbounded allocation | `Read::take`, capped `with_capacity`, recursion limits |
| CWE-22 / CWE-59 | Path traversal, link following | Component validation, `symlink_metadata`, `create_new` |
| CWE-367 | Time-of-check to time-of-use | Act on open handles; `create_new` instead of check-then-create |
| CWE-78 | OS command injection | `Command` with separate arguments; no shell; patched toolchain |
| CWE-117 | Log injection | Escape control characters; structured output |
| CWE-208 | Timing side channel | `subtle` constant-time comparisons |
| CWE-226 / CWE-532 | Secrets in memory or logs | `zeroize`, `secrecy` |
| CWE-1333 | Regex denial of service | `regex` crate (linear time), `size_limit` for untrusted patterns |
| CWE-1357 | Reliance on insufficiently trustworthy component | [Supply-chain controls](./cargo-crates-and-supply-chain.md#supply-chain-controls) |

<a id="standards--further-reading"></a>
## 📚 Standards & Further Reading

- [ANSSI Secure Rust Guidelines](https://anssi-fr.github.io/rust-guide/): rule-by-rule guidance from France's national cybersecurity agency.
- [The Rustonomicon](https://doc.rust-lang.org/nomicon/): how to write and review `unsafe` code.
- [Rust Security Policy](https://www.rust-lang.org/policies/security): reporting vulnerabilities in Rust itself.
- [Comprehensive Rust](https://google.github.io/comprehensive-rust/): Google's course, including unsafe Rust and Android chapters.

## 📎 See Also

- [Practical Programming Techniques & Code Lifecycle](../development-techniques.md)
- [Rust Fundamentals For Security](rust-fundamentals-for-security.md)
- [Cargo, Crates & Supply-Chain Security](cargo-crates-and-supply-chain.md)
- [Rust In Security Tooling, Platforms & Malware](rust-in-security-tooling.md)
- [Rust Security Project Ideas](project-ideas.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
