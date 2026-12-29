# 🧠 Code Intelligence, Git Recovery & Build Efficiency

**Advanced handbook:** [Compiler optimization & build caching](compiler-optimization-and-caching.md).

[Handbook](README.md) · [CLI setup](../development-environment.md) · [Testing and delivery](../testing-and-delivery.md)

## 🎯 Purpose

Use code search and analysis tools well, recover Git work safely, and speed up builds.

| Tool | Understands | Best for |
|---|---|---|
| ripgrep / Git grep | Text | Names, TODOs, configuration |
| AST parser | Language grammar | Structural queries and transformations |
| Tree-sitter | Incrementally updated concrete syntax trees | Syntax navigation, structural queries |
| Language Server Protocol (LSP) | Standard editor/server communication | Definitions, references, diagnostics, refactoring when supported |
| Compiler / static analyzer | Language semantics, selected data flows | Type and security checks |
| Dependency graph | Declared or discovered relationships | Impact analysis |
| Runtime profiler | Observed behavior | CPU, allocations and bottlenecks |

A syntax tree is not a complete semantic model; static analysis cannot guarantee absence of defects.

~~~python
import ast
source = "def example():\n    return 42\n"
tree = ast.parse(source)
names = [node.name for node in ast.walk(tree)
         if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
assert names == ["example"]
~~~

Parse trusted, size-bounded source. Syntax parsing can itself consume resources. Do not evaluate untrusted source. Review automated refactor diffs, preserve comments where required, and compile/test afterward.

<a id="non-destructive-git-recovery-first"></a>
## ♻️ Non-Destructive Git Recovery First

~~~bash
git status --short
git diff
git diff --cached
git log --oneline -15
git reflog -15
git worktree list
~~~

If a lost commit is visible in the local reflog, create a rescue branch at its verified SHA:

~~~bash
git branch rescue/recovered-work VERIFIED_COMMIT_SHA
~~~

Replace the placeholder with the actual commit. Reflogs are local and expire; they do not guarantee recovery of uncommitted or pruned objects. Back up valuable untracked files before changing the working tree. Avoid destructive reset, clean or restore without understanding consequences.

Use git restore --staged to unstage a file while preserving the working copy. Restoring the working tree can discard local edits. Use git revert for reviewed reversal of a published commit. For conflicts, inspect both sides and test integration; do not blindly choose ours or theirs.

<a id="build-efficiency"></a>
## 🛠️ Build Efficiency

| Technique | Benefit | Verify |
|---|---|---|
| Incremental compilation | Rebuild changed dependencies | Clean build matches behavior |
| ccache | Reuse compatible compiler results | Hit rate, compiler/flags, cold vs warm time |
| Parallel build | Use more cores | Memory and I/O headroom |
| Dependency cache | Reduce downloads | Lockfile/platform keys; clean fallback |
| Profile-guided optimization | Optimize representative workloads | Representative profile; regressions |
| Link-time optimization | Cross-unit optimization | Build time, size, compatibility |
| Generated docs | Align API reference with source | Regenerate and inspect drift |

~~~bash
# With ccache installed and configured:
ccache --show-stats
~~~

Use reviewed toolchains and identical benchmarks; report cold and warm build times separately. Avoid sharing writable caches across trust boundaries. A cache miss must not prevent correct builds. CI artifacts preserve outputs; caches store reusable inputs/results, not a substitute for release artifacts. Provenance attestation identifies build origin, not safety.

Use IDE references plus search and tests for dynamic call sites. Document dependency/ownership maps for high-risk modules. Inspect CI timing before caching. Split PRs by coherent interfaces, not arbitrary file counts.

[Python AST](https://docs.python.org/3/library/ast.html) · [Tree-sitter](https://tree-sitter.github.io/tree-sitter/) · [LSP](https://microsoft.github.io/language-server-protocol/) · [Git reflog](https://git-scm.com/docs/git-reflog.html) · [Git restore](https://git-scm.com/docs/git-restore) · [Git worktree](https://git-scm.com/docs/git-worktree) · [ccache](https://ccache.dev/manual/latest.html) · [GitHub artifacts/cache](https://docs.github.com/en/actions/concepts/workflows-and-actions/workflow-artifacts) · [Artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)

[Supply-chain assessment](../../ContainerSecurity/software-supply-chain-assessment.md) · [Development workflow](../development-workflow.md) · [Templates](project-templates.md)

## 📎 See Also

- [Compiler Optimization & Build Caching](compiler-optimization-and-caching.md)
- [CLI & Reproducible Development Environments](../development-environment.md)
- [Debugging, Testing, Secure Delivery & Maintenance](../testing-and-delivery.md)
- [Software Supply-Chain Assessment & SBOM Workflow](../../ContainerSecurity/software-supply-chain-assessment.md)
- [Efficient Development, Testing & Release Workflow](../development-workflow.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
