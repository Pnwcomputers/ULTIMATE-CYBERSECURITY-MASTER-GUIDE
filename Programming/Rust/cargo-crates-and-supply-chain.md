# 📦 Cargo, Crates & Supply-Chain Security

*Part of the [Rust For Cybersecurity](./README.md) section.*

**Prerequisites:** [Rust Fundamentals For Security](./rust-fundamentals-for-security.md). For language-neutral controls, see [Software Supply-Chain Assessment](../../ContainerSecurity/software-supply-chain-assessment.md) and [SBOM & Dependency Analysis](../../ContainerSecurity/sbom-and-dependency-analysis.md).

## 🎯 Purpose

Cargo is Rust's build tool and package manager, and [crates.io](https://crates.io/) is its public registry. This guide covers how Cargo resolves and pins dependencies, which crates are worth knowing for security work, how the ecosystem has been attacked, and the controls that reduce that risk.

<a id="cargo-essentials"></a>
## 💻 Cargo Essentials

| Term | Meaning |
|---|---|
| **Crate** | The unit of compilation: a library (`lib.rs`) or a binary (`main.rs`) |
| **Package** | A `Cargo.toml` plus one or more crates; what gets published to crates.io |
| **Workspace** | Several packages sharing one `Cargo.lock`, one `target/` folder and shared settings |
| **`Cargo.toml`** | The manifest: metadata, dependency *requirements*, features, lints, profiles |
| **`Cargo.lock`** | The exact resolved version **and checksum** of every dependency; commit it for applications and tools |
| **Registry** | Where crates come from; crates.io by default, or a private registry |

Day-to-day commands ([Cargo Book](https://doc.rust-lang.org/cargo/)):

| Command | Use |
|---|---|
| `cargo add <crate>` / `cargo remove <crate>` | Edit dependencies in `Cargo.toml` |
| `cargo update -p <crate>` | Move one dependency to a newer compatible version and update the lockfile |
| `cargo tree -i <crate>` | Show *why* a crate is in your build (reverse dependencies) |
| `cargo tree -d` | List crates present in more than one version |
| `cargo build --locked` | Fail instead of silently changing `Cargo.lock` |
| `cargo fetch --locked` then `--offline` | Download once, then build with no network access |
| `cargo vendor` | Copy all dependency sources into the repository for air-gapped builds |
| `cargo metadata --format-version 1` | Machine-readable dependency graph for your own tooling |

<a id="anatomy-of-a-security-minded-workspace"></a>
## 🛡️ Anatomy Of A Security-Minded Workspace

This is the manifest of the [lab workspace](./labs/README.md), with its comments removed:

```toml
[workspace]
resolver = "3"
members = [
    "crates/log-triage",
    "crates/entropy-inspector",
    "crates/loopback-port-check",
    "crates/integrity-manifest",
]

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
publish = false

[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
unwrap_used = "warn"
expect_used = "warn"
dbg_macro = "warn"
todo = "warn"

[profile.release]
overflow-checks = true
```

| Setting | Security Effect |
|---|---|
| `resolver = "3"` | Prefers dependency versions compatible with the workspace's `rust-version` ([resolver docs](https://doc.rust-lang.org/cargo/reference/resolver.html)) |
| `rust-version` | The minimum supported Rust version (MSRV); Cargo refuses to build with an older compiler |
| `publish = false` | Prevents accidental `cargo publish` of internal tools |
| `unsafe_code = "forbid"` | No member crate can contain `unsafe`, and it cannot be re-allowed locally |
| Clippy `unwrap_used`, `expect_used` | Flags code that would crash on unexpected input (see [panics](./secure-rust-development.md#panics-are-availability-bugs)) |
| `overflow-checks = true` | Integer overflow panics in release builds instead of silently wrapping ([profiles](https://doc.rust-lang.org/cargo/reference/profiles.html#overflow-checks)) |

Member crates opt in with `[lints] workspace = true` and `edition.workspace = true`. A dependency is declared the same way in any manifest:

```toml
[dependencies]
# Caret requirement: any 0.11.x release. default-features = false keeps only what we use.
sha2 = { version = "0.11", default-features = false }
```

<a id="versions-features-editions--msrv"></a>
## 🆕 Versions, Features, Editions & MSRV

- **Semantic versioning.** `"0.11"` means `^0.11`, which accepts any compatible release (`0.11.0` up to, but not including, `0.12.0`). A new compatible release is picked up by `cargo update`, not by an ordinary build, because `Cargo.lock` pins the exact version ([specifying dependencies](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html)).
- **Features** are compile-time switches. They are additive: if any crate in the graph enables a feature, everyone gets it. Turning off `default-features` shrinks the code you compile and audit ([features](https://doc.rust-lang.org/cargo/reference/features.html)).
- **Editions** change language rules per crate, not per ecosystem, so a 2024-edition tool can depend on a 2018-edition crate.
- **MSRV:** the resolver can only honor `rust-version` for crates that declare one. On the first build of the labs, Cargo reported `Locking 9 packages to highest Rust 1.88 compatible versions`.

<a id="evaluating-a-crate-before-you-depend-on-it"></a>
## 💻 Evaluating A Crate Before You Depend On It

Every dependency is code that runs on your build machine and ships to your users. Before adding one, check:

| Question | Where To Look |
|---|---|
| Do I need it, or is it a few lines of `std`? | The four lab tools use only `std`, apart from `sha2` |
| Who can publish new versions? | The crate page on [crates.io](https://crates.io/) lists its owners |
| Does the crate's source match its repository? | Compare the published `.crate` contents (shown by docs.rs "Source") with the tagged commit |
| Is it maintained, and does it have advisories? | Release history; [RustSec](https://rustsec.org/) advisories; open security issues |
| Does it run code at build time? | Look for `build.rs` and `proc-macro = true`; both execute on the build host |
| How much `unsafe` does it use? | [cargo-geiger](https://github.com/geiger-rs/cargo-geiger), or `grep -rn "unsafe"` across the source |
| What does it pull in? | `cargo tree -p <crate>` after adding it; prefer crates with few dependencies |
| Is the name exactly right? | Typosquats copy real crates (see [incidents](#supply-chain-threats-in-the-rust-ecosystem)) |

Community curation helps: [blessed.rs](https://blessed.rs/crates) lists widely recommended crates, [lib.rs](https://lib.rs/) adds categories and activity information, and [docs.rs](https://docs.rs/) hosts documentation built from the published source. Download counts show popularity, not safety.

<a id="security-relevant-crates-by-task"></a>
## 🛡️ Security-Relevant Crates By Task

All crate names below were confirmed on crates.io. Inclusion is not an endorsement or an audit, so evaluate each one with the checklist above.

### Cryptography, TLS & Secrets

| Crate | Use |
|---|---|
| [rustls](https://crates.io/crates/rustls) | TLS 1.2/1.3 written in Rust; a memory-safe alternative to OpenSSL bindings ([repo](https://github.com/rustls/rustls)) |
| [aws-lc-rs](https://crates.io/crates/aws-lc-rs), [ring](https://crates.io/crates/ring) | Cryptographic primitives; both can serve as rustls crypto providers |
| [sha2](https://crates.io/crates/sha2), [sha3](https://crates.io/crates/sha3), [blake3](https://crates.io/crates/blake3) | Hash functions for integrity checks and evidence manifests |
| [aes-gcm](https://crates.io/crates/aes-gcm), [chacha20poly1305](https://crates.io/crates/chacha20poly1305) | Authenticated encryption (AEAD) |
| [argon2](https://crates.io/crates/argon2) | Password hashing and key derivation |
| [ed25519-dalek](https://crates.io/crates/ed25519-dalek), [x25519-dalek](https://crates.io/crates/x25519-dalek) | Signatures and key agreement |
| [subtle](https://crates.io/crates/subtle) | Constant-time comparisons for secrets and MACs |
| [zeroize](https://crates.io/crates/zeroize), [secrecy](https://crates.io/crates/secrecy) | Wipe secrets from memory; wrap secrets so they are not printed by accident |
| [rand](https://crates.io/crates/rand), [getrandom](https://crates.io/crates/getrandom) | Random numbers from the operating system's secure source |
| [rcgen](https://crates.io/crates/rcgen), [x509-parser](https://crates.io/crates/x509-parser) | Generate test certificates; parse and inspect X.509 certificates |

> [!WARNING]
> Do not design your own cryptography. Use high-level, reviewed constructions, and use the operating system or rustls for TLS rather than combining primitives by hand.

### Networking & Packets

| Crate | Use |
|---|---|
| [tokio](https://crates.io/crates/tokio) | Asynchronous runtime for network services and concurrent I/O |
| [hyper](https://crates.io/crates/hyper), [reqwest](https://crates.io/crates/reqwest) | HTTP server/client building blocks; high-level HTTP client |
| [hickory-resolver](https://crates.io/crates/hickory-resolver) | DNS resolver from the [Hickory DNS](https://github.com/hickory-dns/hickory-dns) project |
| [pcap](https://crates.io/crates/pcap), [pcap-parser](https://crates.io/crates/pcap-parser) | Live capture via libpcap; parse pcap/pcapng files offline |
| [etherparse](https://crates.io/crates/etherparse), [pnet](https://crates.io/crates/pnet) | Parse Ethernet/IP/TCP/UDP headers; low-level packet construction |
| [ipnet](https://crates.io/crates/ipnet), [maxminddb](https://crates.io/crates/maxminddb) | CIDR network types; read MaxMind-format IP geolocation databases |

### Parsing, Binaries & Detection

| Crate | Use |
|---|---|
| [nom](https://crates.io/crates/nom), [winnow](https://crates.io/crates/winnow), [binrw](https://crates.io/crates/binrw) | Parser combinators and declarative binary parsing for file formats and protocols |
| [goblin](https://crates.io/crates/goblin), [object](https://crates.io/crates/object), [pelite](https://crates.io/crates/pelite) | Read ELF, PE and Mach-O executables |
| [capstone](https://crates.io/crates/capstone), [iced-x86](https://crates.io/crates/iced-x86) | Disassembly (Capstone bindings; pure-Rust x86/x64 decoder) |
| [yara-x](https://crates.io/crates/yara-x) | Embed the YARA-X scanning engine ([docs](https://virustotal.github.io/yara-x/)) |
| [evtx](https://crates.io/crates/evtx) | Parse Windows `.evtx` event logs ([repo](https://github.com/omerbenamram/evtx)) |
| [mail-parser](https://crates.io/crates/mail-parser) | Parse email messages for phishing triage |
| [regex](https://crates.io/crates/regex), [aho-corasick](https://crates.io/crates/aho-corasick), [memchr](https://crates.io/crates/memchr) | Linear-time regular expressions; multi-pattern IOC search; fast byte search |

### Systems, CLI & Testing

| Crate | Use |
|---|---|
| [clap](https://crates.io/crates/clap) | Command-line argument parsing |
| [serde](https://crates.io/crates/serde), [serde_json](https://crates.io/crates/serde_json) | Serialization, for example JSON output for a SIEM |
| [anyhow](https://crates.io/crates/anyhow), [thiserror](https://crates.io/crates/thiserror) | Error handling for applications and libraries |
| [tracing](https://crates.io/crates/tracing) | Structured logging and diagnostics |
| [rayon](https://crates.io/crates/rayon) | Data parallelism, for example hashing many files |
| [walkdir](https://crates.io/crates/walkdir), [notify](https://crates.io/crates/notify), [tempfile](https://crates.io/crates/tempfile) | Directory traversal; file-change events; safe temporary files |
| [sysinfo](https://crates.io/crates/sysinfo) | Process, CPU and memory information |
| [windows](https://crates.io/crates/windows), [nix](https://crates.io/crates/nix) | Windows API and Unix system-call bindings |
| [proptest](https://crates.io/crates/proptest), [arbitrary](https://crates.io/crates/arbitrary), [libfuzzer-sys](https://crates.io/crates/libfuzzer-sys) | Property-based testing and fuzzing (see [Secure Rust Development](./secure-rust-development.md#testing-fuzzing--verification)) |
| [cyclonedx-bom](https://crates.io/crates/cyclonedx-bom) | Read and write CycloneDX SBOM documents |
| [esp-hal](https://crates.io/crates/esp-hal), [embassy-executor](https://crates.io/crates/embassy-executor) | Embedded Rust for Espressif chips; async executor for microcontrollers |

<a id="supply-chain-threats-in-the-rust-ecosystem"></a>
## 🎯 Supply-Chain Threats In The Rust Ecosystem

A dependency can run code in three places: in a **build script** (`build.rs`) on the build machine, in a **procedural macro** inside the compiler, and in your program at run time. Cargo does not sandbox build scripts or procedural macros.

| Date | Incident | What Happened | Source |
|---|---|---|---|
| May 2022 | `rustdecimal` typosquat | Copied the popular `rust_decimal`; when the `GITLAB_CI` environment variable was set, it downloaded and executed a payload. Fewer than 500 downloads | [Rust blog](https://blog.rust-lang.org/2022/05/10/malicious-crate-rustdecimal/) |
| Sep 2025 | `faster_log`, `async_println` | Typosquats of a logging crate that searched log files for Ethereum and Solana private keys and exfiltrated them at run time; about 8,400 downloads combined | [Rust blog](https://blog.rust-lang.org/2025/09/24/crates.io-malicious-crates-fasterlog-and-asyncprintln/) |
| Dec 2025 | `evm-units`, `uniswap-utils` | Downloaded a payload likely aimed at stealing cryptocurrency; published April 2025 and downloaded more than 7,000 times each | [Rust blog](https://blog.rust-lang.org/2025/12/03/crates.io-malicious-crates-evm-units-and-uniswap-utils/) |
| Dec 2025 | `finch-rust`, `sha-rust` | Imitated the `finch` crate and pulled in a dependency that exfiltrated data | [Rust blog](https://blog.rust-lang.org/2025/12/05/crates.io-malicious-crates-finch-rust-and-sha-rust/) |
| Aug 2026 | `arrayref` compromise | A malicious `arrayref` release was published under the legitimate maintainer's account and made to depend on `proc-macro1`, whose **build script** downloaded a payload. It was online for 86 minutes; `internment` and `append-only-vec` were also affected | [Rust blog](https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/) |

Since February 2026, crates.io removals for malware are always published as [RustSec advisories](https://rustsec.org/), but blog posts are written only when there is evidence of real use ([policy update](https://blog.rust-lang.org/2026/02/13/crates.io-malicious-crate-update/)). Subscribe to the [RustSec feed](https://rustsec.org/feed.xml) rather than waiting for news.

> [!NOTE]
> The `arrayref` case carries the main lesson: a trusted, long-lived crate became malicious through a compromised publisher. Pinning with `Cargo.lock`, reviewing lockfile changes and waiting a few days before adopting brand-new releases each stop a project from picking up a release that is live for only 86 minutes.

<a id="supply-chain-controls"></a>
## 🛡️ Supply-Chain Controls

![Five-stage control flow for Rust dependencies: choose, pin, check, trust, ship](../../assets/diagrams/rust-crate-supply-chain-controls.svg)

*Original diagram summarizing the controls in the table below.*

| Control | What It Does | Source |
|---|---|---|
| Commit `Cargo.lock`, build with `--locked` | Exact versions and checksums; a new dependency cannot appear silently in CI | [Cargo Book](https://doc.rust-lang.org/cargo/commands/cargo-build.html) |
| Review lockfile diffs | New crates, new owners and new build scripts show up as lockfile changes in a pull request | — |
| [cargo-audit](https://github.com/rustsec/rustsec/tree/main/cargo-audit) | Checks `Cargo.lock` against the RustSec advisory database | [RustSec](https://rustsec.org/) |
| [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) | Policy gate for advisories, licenses, duplicate or banned crates, and allowed sources | [Docs](https://embarkstudios.github.io/cargo-deny/) |
| [cargo-vet](https://github.com/mozilla/cargo-vet) | Records who audited which crate version and lets teams import each other's audits | [Mozilla](https://mozilla.github.io/cargo-vet/) |
| [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable) | Embeds the dependency list in the compiled binary so deployed executables can be scanned later | Project README |
| [cargo-cyclonedx](https://github.com/CycloneDX/cyclonedx-rust-cargo) | Generates CycloneDX SBOMs from Cargo metadata | Project README |
| [cargo-geiger](https://github.com/geiger-rs/cargo-geiger) | Counts `unsafe` usage across the dependency tree | Project README |
| Dependabot or Renovate | Opens pull requests for new versions and advisories so updates get reviewed | [GitHub Docs](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference) |
| `cargo vendor` + `--offline` | Builds from reviewed, stored sources with no registry access | [Cargo Book](https://doc.rust-lang.org/cargo/commands/cargo-vendor.html) |

<a id="hands-on-auditing-the-lab-workspace"></a>
## 🧪 Hands-On: Auditing The Lab Workspace

The labs ship a [deny.toml](./labs/deny.toml) policy that allows only MIT and Apache-2.0 licenses, denies wildcard version requirements, and denies any source other than crates.io:

```toml
[bans]
multiple-versions = "warn"
wildcards = "deny"

[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
allow-git = []
```

Install and run the tools (they are separate from the lab workspace):

```bash
cargo install --locked cargo-audit cargo-deny
cd Rust/labs
cargo audit
cargo deny check
cargo tree -p integrity-manifest -e normal
```

Results recorded on December 4, 2026 with cargo-audit 0.23.0 and cargo-deny 0.22.3:

```text
$ cargo audit
      Loaded 1617 security advisories
    Scanning Cargo.lock for vulnerabilities (13 crate dependencies)

$ cargo deny check licenses bans sources
bans ok, licenses ok, sources ok

$ cargo tree -p integrity-manifest -e normal
integrity-manifest v0.1.0
└── sha2 v0.11.3
    ├── cfg-if v1.0.5
    ├── cpufeatures v0.3.1
    └── digest v0.11.3
        ├── block-buffer v0.12.1
        │   └── hybrid-array v0.4.15
        │       └── typenum v1.20.1
        └── crypto-common v0.2.2
            └── hybrid-array v0.4.15 (*)
```

The "13 crate dependencies" are the four lab crates plus nine third-party crates in `Cargo.lock`, all brought in by `sha2`. (`libc` is in the lockfile for `cpufeatures` on some targets, so it does not appear in the Windows tree above.) On the test machine `git` was not installed, so the `cargo deny check advisories` step could not fetch the advisory database; advisories were checked with cargo-audit instead.

> [!TIP]
> Treat a changed `13 crate dependencies` count as a review trigger: something entered or left the dependency graph.

<a id="publishing-crates-safely"></a>
## 💻 Publishing Crates Safely

If you publish your own security tools:

- Run `cargo package --list` before publishing to confirm exactly which files go into the `.crate`; keep test keys, captures and evidence out of it (`include`/`exclude` in `Cargo.toml`).
- Run `cargo publish --dry-run` in CI.
- Use **Trusted Publishing**: crates.io trusts a named GitHub repository and workflow, which exchanges an OpenID Connect token for a short-lived publish token, so no long-lived token is stored in CI secrets ([crates.io update, July 2025](https://blog.rust-lang.org/2025/07/11/crates-io-development-update-2025-07/); [docs](https://crates.io/docs/trusted-publishing)).
- If you must use API tokens, restrict them to specific operations and crates ([token scopes](https://blog.rust-lang.org/2023/06/23/improved-api-tokens-for-crates-io/)). New tokens expire after 90 days by default ([February 2025 update](https://blog.rust-lang.org/2025/02/05/crates-io-development-update/)).
- Protect the GitHub account behind your crates.io login with strong multi-factor authentication, because crates.io signs in through GitHub.
- Publish a `SECURITY.md` explaining how to report vulnerabilities, and request a RustSec advisory when you fix one.

<a id="see-also"></a>
## 📎 See Also

- [Secure Rust Development](./secure-rust-development.md)
- [Hands-On Rust Security Labs](./labs/README.md)
- [Software Supply-Chain Assessment](../../ContainerSecurity/software-supply-chain-assessment.md)
- [Glossary: Rust & memory-safe development terms](../../GLOSSARY.md#rust--memory-safe-development)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
