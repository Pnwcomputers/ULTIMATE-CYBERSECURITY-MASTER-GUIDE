# 🛠️ Compiler Optimization & Build Caching

_Last source review: 2026-12-08. Commands are lab examples; measure on your target._

[Handbook](README.md) · [Code intelligence](code-intelligence-and-builds.md) · [Release engineering](release-engineering.md) · [Project playbooks](project-playbooks.md)

## 🎯 Purpose

Measure what compiler optimization and caching change, with small labs.

<a id="choose-the-optimization-target"></a>
## 🔀 Choose The Optimization Target

Compile time, runtime latency, throughput, memory and binary size are different objectives. Optimize against a measured bottleneck and preserve correctness, hardening, debugging and supported CPU compatibility.

| Technique | Primary effect | Tradeoff |
|---|---|---|
| GCC -O0 / -Og | Debugging and rapid iteration | Reduced runtime optimization |
| GCC -O2 | General optimized baseline | More compilation work; verify target |
| GCC -O3 | Additional loop/vector and other optimization passes | May increase size or regress performance |
| GCC -Os / -Oz (when supported) | Size-oriented optimization | May trade speed for size |
| LTO | Optimization across translation units | More link resources; toolchain compatibility |
| PGO | Optimize for observed execution profiles | Training workload bias and extra build |
| CPU-specific tuning | Instructions/scheduling for target | Binary may fail on older hardware |
| ccache / sccache | Reuse compilation outputs | Cache correctness, storage, trust boundaries |
| Ninja / incremental build | Avoid redundant build steps | Dependency declarations must be correct |

Do not add -ffast-math, -Ofast or native CPU instructions indiscriminately. Floating-point semantics, compiler behavior and supported instruction sets matter; use the compiler documentation for the exact version. Do not remove stack protection, bounds checks, sanitizer coverage or signature verification to improve a benchmark.

<a id="lab-1-compare-gcc-optimization-levels"></a>
## 🧪 Lab 1: Compare GCC Optimization Levels

In a disposable Linux workspace with GCC installed, save this synthetic example as demo.c:

~~~c
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>

int main(void) {
    uint64_t sum = 0;
    for (uint64_t i = 0; i < 1000000; ++i)
        sum += i;
    printf("%" PRIu64 "\n", sum);
    return sum == UINT64_C(499999500000) ? 0 : 1;
}
~~~

~~~bash
gcc --version
gcc -Wall -Wextra -O0 demo.c -o demo-O0
gcc -Wall -Wextra -O2 demo.c -o demo-O2
gcc -Wall -Wextra -O3 demo.c -o demo-O3
gcc -Wall -Wextra -Os demo.c -o demo-Os
for exe in demo-O0 demo-O2 demo-O3 demo-Os; do
    "./$exe" || exit 1
    size "$exe"
done
~~~

All builds should print 499999500000 and return zero. This is a correctness/size demonstration, NOT a reliable runtime benchmark: the compiler may simplify the constant computation. For runtime measurements use representative externally supplied data, enough work to exceed timer resolution, repeat runs and check identical expected results. Record median, spread, input digest and hardware state.

<a id="lab-2-lto-and-pgo"></a>
## 🧪 Lab 2: LTO & PGO

For GCC, using the same demo as a mechanics demonstration:

~~~bash
gcc -O2 -flto demo.c -o demo-lto
./demo-lto
gcc -O2 -fprofile-generate demo.c -o demo-pgo
./demo-pgo
gcc -O2 -fprofile-use demo.c -o demo-pgo
./demo-pgo
~~~

Keep profile-generation and profile-use output paths, build inputs and relevant options compatible. Treat missing/mismatched profile diagnostics as a failure. For a real project use representative inputs, preserve a separate validation set, test rare error paths, and compare against the non-PGO baseline. Clang uses a different instrumentation/merge flow; follow its documented options instead of mixing formats.

<a id="lab-3-cold-vs-warm-compiler-cache"></a>
## 🧪 Lab 3: Cold vs Warm Compiler Cache

For a trusted existing CMake project with CMake, Ninja and ccache installed, use a dedicated new cache directory and build directory:

~~~bash
export CCACHE_DIR="$(mktemp -d)"
cmake -S . -B build-cache-lab -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER_LAUNCHER=ccache \
  -DCMAKE_CXX_COMPILER_LAUNCHER=ccache
time cmake --build build-cache-lab --parallel 2
ccache --show-stats
cmake --build build-cache-lab --target clean
time cmake --build build-cache-lab --parallel 2
ccache --show-stats
ctest --test-dir build-cache-lab --output-on-failure
~~~

Run in a disposable checkout; clean removes generated build outputs. The second build is a warm compiler-cache experiment, not an incremental no-op build. Test commands require a project that actually registers tests; zero tests is not evidence of correctness. Keep the cache path for inspection and remove it through normal lab cleanup. Cache keys must account for compiler, flags, source and dependencies; do not enable unsafe cache shortcuts to inflate hit rates.

| Cache | Key considerations | Example |
|---|---|---|
| Package download | OS, architecture, lockfile, package manager | uv/npm/Cargo downloads |
| Compilation | Compiler identity, flags, target, inputs | ccache, sccache |
| Task/remote build | Declared inputs, command, environment, toolchain | Hermetic build systems |
| CI artifact | Run, commit, target, digest, retention | Test reports and release candidates |

Separate trusted release caches from untrusted PR caches; never cache secrets, signing keys or customer data. Verify a clean cache-free build and avoid restoring an executable as if it were a trusted release artifact. Remote caches require access control, integrity and retention policies.

<a id="language-and-embedded-notes"></a>
## 📝 Language & Embedded Notes

Rust: compare dev and release profiles, inspect Cargo profile options such as lto and codegen-units; use cargo test --release for optimized behavior when relevant. Go: inspect go build and go test caches with documented tools; measure PGO using representative CPU profiles. Python: profile first; interpreter optimizations, native extensions and packaging are separate issues. ESP-IDF: use idf.py size and target tests; measure heap, stack, flash, throughput and mount latency. Do not blindly reuse host GCC flags on ESP32 targets.

<a id="record-results"></a>
## 🗄️ Record Results

Record commit, toolchain, OS/CPU, flags, cache state, jobs, input and digest, compile/link time, binary size, runtime and tests. Repeat cold and warm runs separately. Adopt only changes that meet acceptance and compatibility gates.

<a id="sources"></a>
## 📚 References

[GCC optimization options](https://gcc.gnu.org/onlinedocs/gcc/Optimize-Options.html) · [CMake compiler launcher](https://cmake.org/cmake/help/latest/variable/CMAKE_LANG_COMPILER_LAUNCHER.html) · [ccache manual](https://ccache.dev/manual/latest.html) · [GitHub workflow artifacts and caching](https://docs.github.com/en/actions/concepts/workflows-and-actions/workflow-artifacts)

[CLI setup](../development-environment.md) · [Testing](../testing-and-delivery.md) · [Rust](../Rust/README.md) · [Circuit design](../../HardwareHacking/CircuitDesign/README.md) · [Supply chain](../../ContainerSecurity/software-supply-chain-assessment.md)

**Lab verification (2026-12-08):** GCC 14.2.0 on Linux: all four optimization variants and LTO/PGO examples compiled, printed the expected sum, and exited successfully. Profile-use also passed with missing-profile warnings treated as errors. No runtime speedup is claimed. ccache was unavailable; the cache experiment was not run.

## 📎 See Also

- [Code Intelligence, Git Recovery & Build Efficiency](code-intelligence-and-builds.md)
- [Automated Release Engineering & Software Distribution](release-engineering.md)
- [Applied Engineering Playbooks: Security, IT Automation, Firmware & Repositories](project-playbooks.md)
- [CLI & Reproducible Development Environments](../development-environment.md)
- [Debugging, Testing, Secure Delivery & Maintenance](../testing-and-delivery.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
