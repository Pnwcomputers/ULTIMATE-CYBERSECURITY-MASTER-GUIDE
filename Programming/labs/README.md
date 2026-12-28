<a id="offline-programming-lifecycle-lab"></a>

# 🧪 Offline Programming Lifecycle Lab

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Repeatable report publishing with owned cleanup**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-Programming-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

## 🎯 Purpose

Practice publishing a report safely: the lab owns its scratch directory, cleans up after success and failure, and leaves the previous report in place when publishing fails.

## ⚙️ Function

Runs one standard-library Python program and six regression tests against synthetic data, with no network, credentials or third-party packages.

## 🏆 Goal

Understand what makes a small program safe to rerun and what its tests do and do not prove.

## 📋 When To Use

- Learning resource cleanup, repeatable output and failure handling
- Checking a Python setup with a small offline test suite
- Studying the theory first: read [Program lifecycle](../program-lifecycle-and-cleanup.md)

## 📑 Table Of Contents

- [Quick Start](#-quick-start)
- [Exercises](#-exercises)
- [References](#-references)
- [See Also](#-see-also)

## ⚡ Quick Start

Requirements: Python 3.9+ standard library. No network, credentials or third-party dependencies. The demonstration owns its scratch directory and creates synthetic data only. It does not delete itself, user files or logs. Tests exercise automatic cleanup on normal and exceptional exit, deterministic output, invalid records, and failed publication preserving the previous output.

The [lab source](../programs/lab_lifecycle.py) and [six regression tests](../programs/test_lab_lifecycle.py) live in the existing programs directory to participate in its test discovery.

From the repository root:

```bash
python3 Programming/programs/lab_lifecycle.py
python3 -m unittest discover -s Programming/programs -p 'test_lab_lifecycle.py' -v
```

On Windows use `py -3` instead of `python3` if appropriate. Inspect the code before running it. `os.replace` provides replacement semantics; this lab does not claim durability after a power failure or suitability for hostile shared directories. The tests are isolated and use private temporary directories. The final demo report is disposable; keep real audit reports outside scratch directories.

<a id="exercises"></a>
## 🧪 Exercises

- Predict the first and second publish return values, then run the demonstration.
- Permute the same synthetic records and check that the JSON is unchanged.
- Review the mocked replacement failure and explain why the prior report remains intact.
- Add a test using a new synthetic record combination without changing the production function.

<a id="references"></a>
## 📚 References

[Python tempfile](https://docs.python.org/3/library/tempfile.html) · [os.replace](https://docs.python.org/3/library/os.html#os.replace) · [unittest.mock](https://docs.python.org/3/library/unittest.mock.html)

## 📎 See Also

- **Nearby pages:** [Programming techniques](../development-techniques.md) · [Program lifecycle](../program-lifecycle-and-cleanup.md) · [Testing and delivery](../testing-and-delivery.md) · [AI coding](../ai-assisted-development.md)

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
