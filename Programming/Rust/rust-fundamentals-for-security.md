# 🦀 Rust Fundamentals For Security

*Part of the [Rust For Cybersecurity](./README.md) section.*

**Prerequisites:** basic programming in any language. Byte-level ideas from [Hexadecimal & Binary Data Analysis](../../Algorithms/hexadecimal-and-binary-analysis.md) help with the parsing examples.

## 🎯 Purpose

This guide covers the parts of Rust that matter most for security work: how the ownership model removes memory-safety bugs, how types make failure explicit, and where the guarantees stop.

<a id="what-rust-is"></a>
## 💻 What Rust Is

Rust compiles ahead of time to native code. It has no garbage collector and no mandatory runtime, so it fits the places C and C++ have traditionally held: kernels, firmware, parsers, network daemons and CLI tools.

- **Releases:** a new stable compiler ships every six weeks ([release train](https://doc.rust-lang.org/book/appendix-07-nightly-rust.html)). When this page was last checked (10 December 2026) the newest release was [Rust 1.100.1](https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/), published 27 November 2026; check the [release notes](https://doc.rust-lang.org/releases.html) for the current version.
- **Editions:** opt-in language revisions (2015, 2018, 2021, 2024) that a crate selects in `Cargo.toml`. Crates on different editions interoperate. The 2024 edition was stabilized in [Rust 1.85.0](https://blog.rust-lang.org/2025/02/20/Rust-1.85.0/), and it tightened several `unsafe` rules (see [Unsafe Rust](#unsafe-rust-the-escape-hatch)).
- **Toolchain:** [rustup](https://rustup.rs/) installs and updates `rustc`, `cargo`, `clippy` (lints) and `rustfmt` (formatting).

<a id="why-memory-safety-matters"></a>
## ⚠️ Why Memory Safety Matters

Memory-safety bugs (use-after-free, buffer overflows, out-of-bounds reads and data races) have been a major source of serious vulnerabilities in particular large C and C++ codebases. The following are project-specific historical observations, not a universal or current industry-wide percentage:

| Organization | Finding | Source |
|---|---|---|
| Microsoft | Microsoft's July 2019 analysis reported approximately 70% of the CVEs it assigned were memory-safety issues | [MSRC, 16 Jul 2019](https://www.microsoft.com/en-us/msrc/blog/2019/07/a-proactive-approach-to-more-secure-code) |
| Chromium | Around 70% of high-severity security bugs are memory-unsafety problems | [Chromium memory safety](https://www.chromium.org/Home/chromium-security/memory-safety/) |
| Android | Memory-safety share of vulnerabilities fell from 76% (2019) to 24% (2024) as new code shifted to memory-safe languages | [Google, 25 Sep 2024](https://security.googleblog.com/2024/09/eliminating-memory-safety-vulnerabilities-Android.html) |
| Android | Below 20% in 2025; about 0.2 memory-safety vulnerabilities per million lines of Rust versus about 1,000 per million historically for C/C++ | [Google, 13 Nov 2025](https://blog.google/security/rust-in-android-move-fast-fix-things/) |

Government guidance has followed the data:

| Publication | Date | Key Point |
|---|---|---|
| [NSA: Software Memory Safety](https://media.defense.gov/2022/Nov/10/2003112742/-1/-1/0/CSI_SOFTWARE_MEMORY_SAFETY.PDF) | Nov 2022 | Use memory-safe languages where possible; Rust is among those named |
| [CISA and partners: The Case for Memory Safe Roadmaps](https://www.cisa.gov/case-memory-safe-roadmaps) | Dec 2023 | Manufacturers should publish roadmaps for moving to memory-safe languages |
| [ONCD: Back to the Building Blocks](https://bidenwhitehouse.archives.gov/wp-content/uploads/2024/02/Final-ONCD-Technical-Report.pdf) | Feb 2024 | White House technical report on memory-safe languages and measurable software security (archived URL) |
| [CISA/NSA: Memory Safe Languages](https://www.cisa.gov/resources-tools/resources/memory-safe-languages-reducing-vulnerabilities-modern-software-development) | Jun 2025 | Practical adoption obstacles and steps |

> [!TIP]
> Most organizations do not rewrite everything. The Android results come mainly from writing **new** code in memory-safe languages while older C/C++ ages and gets fixed. A realistic roadmap targets new components, parsers of untrusted input and network-facing services first.

<a id="ownership-borrowing--lifetimes"></a>
## 💻 Ownership, Borrowing & Lifetimes

![Six Rust rules with examples and the bug class each prevents, plus what Rust does not prevent](../../assets/diagrams/rust-ownership-borrowing-rules.svg)

*Original diagram. Rules apply to safe Rust; `unsafe` code must uphold them manually.*

The compiler's **borrow checker** enforces three rules ([Book, chapter 4](https://doc.rust-lang.org/book/ch04-00-understanding-ownership.html)):

1. Each value has exactly one owner. When the owner goes out of scope, the value is dropped (freed) once.
2. You may have **either** any number of shared references (`&T`) **or** exactly one mutable reference (`&mut T`) at a time.
3. A reference can never outlive the value it points to (lifetimes).

The classic use-after-free pattern is rejected at compile time:

```rust
// Does not compile: error[E0382]: borrow of moved value: `evidence`
fn main() {
    let evidence = vec![0x4d_u8, 0x5a];
    let archived = evidence; // ownership moves to `archived`
    println!("{:?}", evidence); // use after move: rejected by the compiler
    drop(archived);
}
```

In C, the equivalent (`free(p); use(p);`) compiles and becomes a security bug. Rust turns the bug into a build failure. The rule about one writer at a time also rules out iterator invalidation and, across threads, data races.

<a id="types-that-encode-security-decisions"></a>
## 🛡️ Types That Encode Security Decisions

Rust has no null pointers and no exceptions. Absence is `Option<T>`, failure is `Result<T, E>`, and `match` must handle every case. That makes "forgot to check the error" a compile-time problem instead of a runtime one.

Validated types ("parse, don't validate") let the compiler carry a security check through the program. Here a `Port` can only exist if it passed validation, and narrowing conversions use `TryFrom` instead of a silent truncating cast:

```rust
use std::fmt;

/// A TCP port that is known to be in 1..=65535.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port(u16);

#[derive(Debug, PartialEq, Eq)]
pub enum PortError {
    NotANumber,
    OutOfRange,
}

impl TryFrom<&str> for Port {
    type Error = PortError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let wide: u32 = text.trim().parse().map_err(|_| PortError::NotANumber)?;
        // `wide as u16` would silently truncate 65_536 to 0; try_from refuses.
        let port = u16::try_from(wide).map_err(|_| PortError::OutOfRange)?;
        if port == 0 {
            return Err(PortError::OutOfRange);
        }
        Ok(Port(port))
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn main() {
    assert_eq!(Port::try_from("443").map(|p| p.to_string()), Ok("443".to_string()));
    assert_eq!(Port::try_from("65536"), Err(PortError::OutOfRange));
    assert_eq!(Port::try_from("0"), Err(PortError::OutOfRange));
    assert_eq!(Port::try_from("ssh"), Err(PortError::NotANumber));
}
```

The `?` operator returns early with the error. Use it in place of `.unwrap()`, which panics and ends the program if the value is missing (see [panics as an availability bug](./secure-rust-development.md#panics-are-availability-bugs)).

<a id="fearless-concurrency-send--sync"></a>
## 💻 Fearless Concurrency: Send & Sync

The marker traits `Send` (may move to another thread) and `Sync` (may be shared between threads) are checked by the compiler. Sharing a plain counter between threads does not compile. A shared `Arc<Mutex<_>>` or an atomic does ([Book, chapter 16](https://doc.rust-lang.org/book/ch16-00-concurrency.html)):

```rust
use std::sync::{Arc, Mutex};
use std::thread;

fn main() {
    let alerts = Arc::new(Mutex::new(Vec::new()));
    let workers: Vec<_> = (0..4)
        .map(|id| {
            let alerts = Arc::clone(&alerts);
            thread::spawn(move || {
                // The lock guard is the only way to reach the data.
                if let Ok(mut list) = alerts.lock() {
                    list.push(format!("sensor-{id}: heartbeat"));
                }
            })
        })
        .collect();
    for worker in workers {
        let _ = worker.join();
    }
    let total = alerts.lock().map(|list| list.len()).unwrap_or(0);
    assert_eq!(total, 4);
}
```

Rust prevents **data races**. It does not prevent **deadlocks** or higher-level race conditions such as time-of-check to time-of-use (TOCTOU) on files.

<a id="unsafe-rust-the-escape-hatch"></a>
## 💻 Unsafe Rust: The Escape Hatch

Inside an `unsafe` block, Rust allows five extra operations ([Book: Unsafe Rust](https://doc.rust-lang.org/book/ch20-01-unsafe-rust.html)):

- dereferencing raw pointers
- calling `unsafe` functions, including C functions through FFI (foreign function interface)
- accessing mutable statics
- implementing `unsafe` traits
- accessing fields of unions

Every other check (borrowing, types, bounds) still applies. The programmer becomes responsible for the invariants the compiler can no longer prove, and getting them wrong is **undefined behavior** (UB).

Facts worth knowing:

- **How common it is:** the Rust Foundation found that about 19% of significant crates use `unsafe` directly, and about 34% call into a crate that does ([Unsafe Rust in the Wild, May 2024](https://rustfoundation.org/media/unsafe-rust-in-the-wild-notes-on-the-current-state-of-unsafe-rust/)). Most of those uses are calls into C or C++ libraries.
- **2024 edition changes:** `extern` blocks must be marked `unsafe` ([edition guide](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)), and the [`unsafe_op_in_unsafe_fn`](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html) lint warns by default, so each unsafe operation needs its own visible block.
- **Projects without `unsafe`:** a crate can refuse unsafe code entirely with `#![forbid(unsafe_code)]`. The [labs](./labs/README.md) do this through a workspace lint.
- **Further reading:** review guidance is in the [Rustonomicon](https://doc.rust-lang.org/nomicon/) and in [Secure Rust Development](./secure-rust-development.md#unsafe-code-policy).

<a id="memory-safety-what-rust-prevents--what-it-does-not"></a>
## ⚠️ Memory Safety: What Rust Prevents & What It Does Not

| Bug Class | Safe Rust | Notes & Sources |
|---|---|---|
| Use-after-free, double free (CWE-416, CWE-415) | Prevented | Ownership and lifetimes |
| Out-of-bounds read/write (CWE-125, CWE-787) | Prevented | Bounds checks panic instead of reading memory |
| Data races (CWE-362 subset) | Prevented | `Send`/`Sync`; other race conditions remain possible |
| Null pointer dereference (CWE-476) | Prevented | `Option<T>` replaces null |
| Integer overflow (CWE-190) | **Not prevented in release builds** | Debug builds panic; release builds wrap unless `overflow-checks = true` ([Book](https://doc.rust-lang.org/book/ch03-02-data-types.html), [Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html#overflow-checks)) |
| Memory leaks | Not prevented | Leaking is safe: [`std::mem::forget`](https://doc.rust-lang.org/std/mem/fn.forget.html) and [`Box::leak`](https://doc.rust-lang.org/std/boxed/struct.Box.html#method.leak) are safe functions ([Nomicon](https://doc.rust-lang.org/nomicon/leaking.html)) |
| Panics and resource exhaustion (CWE-400) | Not prevented | An `unwrap()` on hostile input is a denial of service |
| Logic flaws, auth bypass, injection | Not prevented | Path traversal, command injection, log injection, broken access control |
| Deadlocks, TOCTOU | Not prevented | Design and review issue |
| Bugs inside `unsafe` and FFI | Not prevented | See examples below |
| Malicious dependencies | Not prevented | See [supply chain](./cargo-crates-and-supply-chain.md#supply-chain-threats-in-the-rust-ecosystem) |

Real examples that keep expectations honest:

| Incident | What Happened | Source |
|---|---|---|
| CVE-2025-68260 (Linux kernel) | The first CVE in kernel Rust code: a race in an `unsafe` block of the Android binder driver (`rust_binder`) that could corrupt a linked list and crash the kernel | [Kernel CVE announcement](https://lore.kernel.org/linux-cve-announce/2025121614-CVE-2025-68260-558d@gregkh/T/) |
| CrabbyAVIF near-miss (Android) | A linear buffer overflow in `unsafe` Rust, found and fixed before release | [Google, Nov 2025](https://blog.google/security/rust-in-android-move-fast-fix-things/) |
| CVE-2024-24576 "BatBadBut" (std) | `std::process::Command` did not properly escape arguments when invoking `.bat`/`.cmd` files on Windows; rated critical for that use | [Rust blog, Apr 2024](https://blog.rust-lang.org/2024/04/09/cve-2024-24576/) |
| CVE-2022-21658 (std) | `std::fs::remove_dir_all` race allowed symlink following (CWE-363) | [Rust blog, Jan 2022](https://blog.rust-lang.org/2022/01/20/cve-2022-21658/) |

Keep the toolchain updated: standard-library fixes reach you only through a new `rustc` release.

<a id="install--first-project"></a>
## 📦 Install & First Project

```bash
rustup update stable
cargo new --bin triage-demo
cd triage-demo
cargo run              # build and run (debug profile)
cargo test             # unit and integration tests
cargo clippy -- -D warnings
cargo fmt --check
cargo build --release  # optimized binary in target/release/
```

| Command | Purpose |
|---|---|
| `cargo check` | Fast type-check without producing a binary |
| `cargo add serde --features derive` | Add a dependency to `Cargo.toml` |
| `cargo tree` | Show the full dependency graph |
| `cargo doc --open` | Build and open documentation for your crate and its dependencies |
| `rustup target add aarch64-unknown-linux-gnu` | Add a cross-compilation target, for example for ARM single-board computers |

On Windows, rustup prompts for the Microsoft C++ build tools on first install. The `x86_64-pc-windows-gnu` target is an alternative.

<a id="learning-path--references"></a>
## 🎓 Learning Path & References

| Step | Guide / Activity |
|---|---|
| 1 | Read chapters 1–9 of [The Rust Programming Language](https://doc.rust-lang.org/book/) |
| 2 | Work through [Rustlings](https://rustlings.rust-lang.org/) |
| 3 | Run and extend the [Rust security labs](./labs/README.md) |
| 4 | Read [Secure Rust Development](./secure-rust-development.md) and the [ANSSI Secure Rust Guidelines](https://anssi-fr.github.io/rust-guide/) |
| 5 | Pick a project from [Rust Security Project Ideas](./project-ideas.md) |
| 6 | For `unsafe` or FFI work, study [The Rustonomicon](https://doc.rust-lang.org/nomicon/) and [The Rust Reference](https://doc.rust-lang.org/reference/) |

<a id="see-also"></a>
## 📎 See Also

- [Cargo, Crates & Supply-Chain Security](./cargo-crates-and-supply-chain.md)
- [Advanced Techniques Part 2](../../advanced_techniques_part2.md): defensive memory-safety concepts
- [Glossary: Rust & memory-safe development terms](../../GLOSSARY.md#rust--memory-safe-development)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
