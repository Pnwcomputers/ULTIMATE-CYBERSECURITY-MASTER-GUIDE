# Guide Template

Copy the block below into a new file and replace the example text. Existing guides use the same layout. Section README pages follow the [section landing-page layout](../STYLE_GUIDE.md#5-cross-referencing--navigation) instead. The [style guide](../STYLE_GUIDE.md) has the full rules.

| Part | Keep Or Drop |
|---|---|
| Title, purpose, See Also, footer | Keep on every guide |
| Review line | Keep once a person has checked the page |
| Jump line | Keep when the page has a checklist, commands, a quick reference, a procedure or troubleshooting |
| Authorization callout | Required when the main subject is offensive or dual-use ([style guide, section 4](../STYLE_GUIDE.md#4-offensive-content-safety-header)) |
| Prerequisites, When To Use | Keep when they help a reader decide whether to continue |
| Verification Record | Required before a guide is labelled lab-tested; otherwise state what was not tested |
| Contents list | Required when the guide passes 300 lines |

~~~markdown
# 📌 Topic Name & Scope

_Last reviewed: YYYY-MM-DD_

**⚡ Jump to:** [Procedure](#️-procedure) · [Troubleshooting](#-troubleshooting)

> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized security
> testing, education, and defensive research. Testing outside your authorization
> may violate applicable law, contracts, or policy; legal requirements depend on
> jurisdiction and circumstances. Obtain written authorization and stay within
> scope. See [LEGAL.md](../LEGAL.md).

**Prerequisites:** link to what a reader needs first.

**Evidence status:** what was checked, how, on which versions, and what was not tested.

## 🎯 Purpose

One or two sentences: the job this guide does.

## 📋 When To Use

- A situation that should bring someone here.
- When to use a different guide instead, with a link.

## 🛠️ Procedure

### 1. First Step

What to do, then the command, then how to tell it worked.

## 🩹 Troubleshooting

| Symptom | Fix |
|---|---|
| What the reader sees | What to do about it |

## ✅ Verification Record

| Checked | Result |
|---|---|
| Versions, input and command | Observed output, date, and what this does not prove |

## 📚 References

- Primary vendor or standards source, with a direct link.

## 📎 See Also

- Related guide in this repository, linked in both directions.

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
~~~

## Checklists & Cheat Sheets

Pages used on site have a shorter top. Put Purpose and When To Use first, then the checklist or the commands. Move Function, Goal and diagrams below them.

## Before Opening A Pull Request

1. Link the new page from its section index.
2. Add its labels to [pages.yml](./pages.yml) and run `python tools/guide_metadata.py`.
3. Run `python tools/generate_documentation_index.py`, then `python tools/check_page_layout.py --fix-contents` to write the contents list and jump line.
4. Run `make docs`, which also checks the layout.

---

[Guide Metadata](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Legal Notice](../LEGAL.md)
