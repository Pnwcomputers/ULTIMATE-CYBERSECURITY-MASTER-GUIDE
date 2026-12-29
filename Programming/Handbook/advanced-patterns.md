# 💻 Advanced Programming Patterns

[Handbook](README.md) · [Programming techniques](../development-techniques.md) · [Algorithms](../../Algorithms/README.md)

## 🎯 Purpose

| Pattern | Useful for | Tradeoff |
|---|---|---|
| Generators / iterators | Streaming large logs | One-pass state, deferred errors |
| Decorators | Cross-cutting instrumentation | Hidden behavior if overused |
| Reflection | Inspect types and interfaces at runtime | Dynamic failures |
| Metaprogramming | Generate repetitive schema or bindings | Harder debugging |
| Composition | Combine independent behavior | Clear interfaces needed |
| Plugin registry | Optional exporters or collectors | Plugins inherit host permissions unless isolated |
| Event-driven design | Decouple producers and consumers | Duplicate delivery, ordering, backpressure |
| Reactive streams | Continuous transformations | Cancellation, resource management |
| Command pattern | Plan, execute and audit changes | Undo is not always possible |
| Dependency inversion | Test without live infrastructure | Additional interfaces |
| Bounded memoization | Reuse pure computations | Invalidation and memory |
| Capability-based design | Pass narrow interfaces | Not itself OS isolation |

Choose the simplest pattern that satisfies a real requirement. Do not dynamically evaluate untrusted strings.

<a id="streaming"></a>
## 💻 Streaming

~~~python
from itertools import islice

def nonempty_lines(lines):
    for line in lines:
        value = line.strip()
        if value:
            yield value

assert list(islice(nonempty_lines(["", "alpha", "beta"]), 1)) == ["alpha"]
~~~

Generators defer work until iteration, not individual record size. Apply limits at the source; explicitly manage resource lifetime.

<a id="decorators-and-extension-points"></a>
## 💻 Decorators & Extension Points

~~~python
from functools import wraps

def require_nonempty(fn):
    @wraps(fn)
    def wrapper(value):
        if not value:
            raise ValueError("empty input")
        return fn(value)
    return wrapper

@require_nonempty
def normalize(value):
    return value.strip().lower()

assert normalize(" TEST ") == "test"
~~~

This checks emptiness before normalization, not all invalid inputs. Prefer explicit domain validation where rules are complex. functools.wraps preserves useful wrapper metadata.

~~~python
FORMATTERS = {"plain": str, "upper": lambda x: str(x).upper()}

def format_value(kind, value):
    if kind not in FORMATTERS:
        raise ValueError("unknown formatter")
    formatter = FORMATTERS[kind]
    return formatter(value)

assert format_value("upper", "ok") == "OK"
~~~

Python importlib.metadata entry points can advertise independently installed plugins. Loading them can execute package code. Review origin and version; run untrusted extensions in a separate restricted process or VM rather than importing in a privileged host.

<a id="event-driven-architecture"></a>
## 🏗️ Event-Driven Architecture

~~~mermaid
flowchart LR
 A[Producer] --> B[Durable queue]
 B --> C[Bounded consumer]
 C --> D[Validate and deduplicate]
 D --> E[Apply authorized operation]
 E --> F[Record result and acknowledge]
 C --> G[Retry or dead-letter]
~~~

Use versioned schemas, stable event IDs, bounded retries, explicit acknowledgment and observability. A crash after a side effect but before acknowledgment may cause redelivery: use idempotency keys or reconciliation. Do not claim exactly-once without proving the end-to-end contract. Restrict dead-letter retention and access.

<a id="generation-and-reflection"></a>
## 📡 Generation & Reflection

Generate typed clients or documentation from reviewed schemas. Pin the generator version, keep handwritten code separate, regenerate and diff in CI. Reflection cannot replace interface tests. Compile-time generation and macros may reduce runtime work but increase build costs and complexity; measure. Prefer structured syntax analysis to text substitution for refactors. Self-modification is unnecessary for ordinary automation.

[Python functools](https://docs.python.org/3/library/functools.html) · [Package metadata](https://docs.python.org/3/library/importlib.metadata.html) · [Python AST](https://docs.python.org/3/library/ast.html)

## 📎 See Also

- [Code intelligence](code-intelligence-and-builds.md)
- [Resource lifecycle](../program-lifecycle-and-cleanup.md)
- [Project playbooks](project-playbooks.md)
- [CLI interoperability](../../Data-Engineering/CLI-Programming/README.md)
- [AI data contracts](../../AI/structured-outputs-and-data-contracts.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
