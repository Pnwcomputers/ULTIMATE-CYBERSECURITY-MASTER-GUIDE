# ♻️ Program Lifecycle, Self-Cleanup & Disposable Workflows

**Verification status:** Documentation comparison and source review; illustrative example and diagrams require runtime/rendering checks.

[Programming Hub](README.md) · [Techniques](development-techniques.md) · [CLI setup](development-environment.md) · [Testing & delivery](testing-and-delivery.md) · [Master Index](../README.md)

## 🎯 Purpose

Collect practical programming techniques, with a lab on starting, stopping and cleaning up programs correctly.

<a id="distinguish-related-concepts"></a>
## 📖 Distinguish Related Concepts

| Term | Meaning and application |
|---|---|
| Self-cleaning program | Releases resources it owns, such as test fixtures |
| Self-deleting code | Removes its own executable or source after use; prefer an external package manager or job controller |
| One-shot job | Runs a bounded task, records outcome and exits |
| Ephemeral worker | Disposable CI or test runtime recreated from a known image |
| Quine | Program that outputs its own source; distinct from self-deletion |
| Self-modifying code | Changes executable instructions at runtime, e.g. JIT; not cleanup |
| Dead-code elimination | Compiler removes provably unnecessary code |
| Self-healing service | Detects failure and attempts bounded recovery with alerts |

Removing a program is not secure erasure: filesystems, SSDs, snapshots, backups and open handles may preserve data. Windows and Unix handle file deletion differently. Do not delete audit logs, evidence, arbitrary user files or installed binaries. Preserve forensic originals and work on copies.

~~~mermaid
flowchart TD
 A[Create durable job record] --> B[Allocate private scratch]
 B --> C[Run bounded task]
 C --> D[Validate result]
 D --> E[Publish durable output]
 C -->|Failure| F[Record failure]
 D -->|Failure| F
 E --> G[Release owned scratch resources]
 F --> G
 G --> H[Return meaningful status]
~~~

Use private runtime-created scratch space rather than predictable shared paths. Keep reports and audit records outside scratch space. Bound lifetime and size; cleanup must not conceal the original error.

~~~python
from pathlib import Path
from tempfile import TemporaryDirectory

with TemporaryDirectory(prefix="pnwc-demo-") as scratch:
    artifact = Path(scratch) / "example.txt"
    artifact.write_text("synthetic test data", encoding="utf-8")
    assert artifact.read_text(encoding="utf-8") == "synthetic test data"
assert not artifact.exists()
~~~

The context manager requests cleanup on normal exit, including ordinary exceptions. Permissions, open handles, abrupt termination or power loss can prevent cleanup. This is not a data-sanitization mechanism and does not delete the program itself.

| Runtime | Lifecycle mechanism |
|---|---|
| Python | with, try/finally, atexit for normal interpreter shutdown |
| Bash | EXIT trap for owned resources; fatal termination can bypass it |
| Java, C# and PowerShell | try/finally for ordinary exception handling; OS termination can bypass cleanup; PowerShell literal paths avoid wildcard interpretation |
| Go | defer near successful acquisition; arguments are evaluated when registered; os.Exit bypasses defers |
| Rust | RAII and Drop; abrupt termination or abort can bypass destructors |
| C++ | RAII and scoped objects; abrupt termination can bypass destructors |

Use a trusted package manager, installer controller or CI job for managed installation/uninstallation. An explicitly invoked uninstaller should use a manifest, preview, ownership checks, confirmation and logs; preserve user data and recovery paths. A build clean target should remove only declared generated artifacts. Record version, outcome and approved scope. A one-shot task does not need to remove itself to be finished.

Test ordinary success and exceptions, permission failures, independent concurrent scratch spaces and restart after an abrupt failure. Retention requirements override cleanup. Unexpected executable disappearance, deleted logs or inconsistent artifact history warrant investigation; disappearance alone does not prove malicious behavior.

<a id="offline-lifecycle-lab"></a>
## 🧪 Offline Lifecycle Lab

Run the [offline lifecycle lab](./labs/README.md) to see deterministic output, idempotent publication, private staging and failure-path tests together. Its report is synthetic and deliberately lives in a temporary workspace; real evidence and audit records must be retained outside disposable scratch space. The lab does not delete its executable or any existing user files.

<a id="temporary-feature-flags"></a>
## ⚙️ Temporary Feature Flags

A temporary release flag needs an owner, expiry or migration milestone, acceptance criteria, tests for both states and a reviewed removal change. CI can report overdue flags. Long-lived operational switches have different lifecycle requirements; flags do not replace authorization. See [Feature Toggles](https://martinfowler.com/articles/feature-toggles.html).

<a id="sources-and-related-resources"></a>
## 📎 See Also & Sources

[Go defer](https://go.dev/blog/defer-panic-and-recover) · [Rust ownership](https://doc.rust-lang.org/stable/book/ch04-01-what-is-ownership.html) · [Issue-to-release workflow](development-workflow.md)

- [Python tempfile](https://docs.python.org/3/library/tempfile.html)
- [Python atexit](https://docs.python.org/3/library/atexit.html)
- [NIST SSDF](https://csrc.nist.gov/projects/ssdf)
- [Digital forensics](../IncidentResponse/Digital-Forensics/README.md)
- [Reverse engineering](../ReverseEngineering/README.md)
- [OPSEC](../OPSEC/README.md)
- [Rust](Rust/README.md)
- [Templates](templates/README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
