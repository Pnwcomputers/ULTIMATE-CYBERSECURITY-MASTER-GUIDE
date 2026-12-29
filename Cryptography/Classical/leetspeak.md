# 🔢 Leetspeak (1337)

_Last reviewed: 2026-11-20_

> [!IMPORTANT]
> **Historical and educational content.** Nothing in this section is secure for real
> data. For protecting information, use the modern algorithms in
> [algorithms.md](../algorithms.md) and [applied-crypto.md](../applied-crypto.md).

[🏠 Classical Index](README.md) · [Alternative Alphabets →](alphabets.md)

## 🎯 Purpose

Look up leetspeak characters, words and usage.

Leet tiers, basic and advanced replacement charts, and leet grammar and slang.

Leetspeak ("elite speak") grew out of 1980s bulletin board systems (BBS) and early hacker, phreaker and gaming culture. It was used to signal in-group status and to slip past keyword filters on boards and chat systems. It works by replacing letters with numbers, punctuation or symbols that share a similar *shape* (or occasionally a similar *sound*).

<a id="the-leet-tiers"></a>
## 🔐 The Leet Tiers

Leet is not one alphabet; it is a spectrum. The further down the table, the harder it is for humans (and naive filters) to read.

| Tier | Name | What changes | `HACKER` | `PASSWORD` |
| :---: | :--- | :--- | :--- | :--- |
| 0 | Plain | Nothing | `HACKER` | `PASSWORD` |
| 1 | Basic leet | Vowels + S/T → digits | `H4CK3R` | `P455W0RD` |
| 2 | Standard leet | Most shape-alike digits (B, G, L, Z too) | `H4CK3R` | `P455W0RD` |
| 3 | Structural | Letters drawn from ASCII strokes | `\|-\|/-\(\|<3\|2` | `\|*/-\55\/\/()\|2\|)` |
| 4 | Symbolic | Unicode/currency look-alikes | `♓₳©₭€®` | `₱₳§§ω()®Ð` |
| 5 | Mixed / Ultra | Random mix of tiers + case | `\|-\|4(k3Я` | `P@$5\^/0\|2Ð` |

```mermaid
flowchart LR
    word["Original text: PASSWORD"] -->|"A -> 4"| one["P4SSWORD"]
    one -->|"S -> 5; O -> 0"| two["P455W0RD"]
    two -->|"A -> @"| three["P@55W0RD"]
    three --> conclusion["Readable variants; no secret key"]
```

*Leet changes how a word looks; it does not encrypt the text or add a secret key.*

<a id="basic-leet-chart"></a>
## 🔐 Basic Leet Chart

The most widely recognized one-for-one replacements.

| Letter | Common | Alternate |
| :---: | :---: | :---: |
| **A** | `4` | `@` |
| **B** | `8` | `6` |
| **C** | `(` | `<` |
| **D** | `\|)` | — |
| **E** | `3` | — |
| **F** | `\|=` | `ph` |
| **G** | `6` | `9` |
| **H** | `#` | `\|-\|` |
| **I** | `1` | `!` |
| **J** | `_\|` | — |
| **K** | `\|<` | — |
| **L** | `1` | `\|_` |
| **M** | `\|\/\|` | `/\/\` |
| **N** | `/\/` | `^/` |
| **O** | `0` | `()` |
| **P** | `\|*` | `\|o` |
| **Q** | `9` | `0_` |
| **R** | `\|2` | `12` |
| **S** | `5` | `$` |
| **T** | `7` | `+` |
| **U** | `\|_\|` | `(_)` |
| **V** | `\/` | — |
| **W** | `\/\/` | `vv` |
| **X** | `><` | `%` |
| **Y** | `'/` | `¥` |
| **Z** | `2` | `7_` |

<a id="advanced-ultra-leet-chart"></a>
## 🔐 Advanced ("Ultra") Leet Chart

Structural leet draws each letter from multiple ASCII strokes. Symbolic leet borrows characters from currency signs, other scripts and symbol blocks.

| Letter | Structural (multi-char) | Symbolic (Unicode / currency) |
| :---: | :--- | :--- |
| **A** | `/\` or `/-\` | `₳` or `∆` |
| **B** | `\|3` or `13` | `฿` or `ß` |
| **C** | `(` or `[` | `©` or `¢` |
| **D** | `\|)` or `\|>` | `Ð` or `∂` |
| **E** | `[-` or `&` | `€` or `Ɛ` |
| **F** | `\|=` or `ph` | `₣` or `ƒ` |
| **G** | `(_+` or `C-` | `₲` or `Ǥ` |
| **H** | `\|-\|` or `}{` | `♓` or `╫` |
| **I** | `][` or `\|` | `¡` or `ɨ` |
| **J** | `_\|` or `</` | `¿` or `ʝ` |
| **K** | `\|<` or `\|{` | `₭` or `κ` |
| **L** | `\|_` or `1_` | `£` or `∟` |
| **M** | `\|\/\|` or `/\/\` | `₥` or `♍` |
| **N** | `/\/` or `^/` | `₪` or `И` |
| **O** | `()` or `[]` | `Ø` or `Ω` |
| **P** | `\|*` or `\|o` | `₱` or `þ` |
| **Q** | `O_` or `(,)` | `ℚ` or `Ǫ` |
| **R** | `\|2` or `12` | `®` or `Я` |
| **S** | `5` or `$` | `§` or `ʂ` |
| **T** | `~\|~` or `+` | `†` or `₮` |
| **U** | `\|_\|` or `\_/` | `µ` or `Ʉ` |
| **V** | `\/` or `\|/` | `√` or `◊` |
| **W** | `\/\/` or `\^/` | `₩` or `ω` |
| **X** | `><` or `)(` | `×` or `ℵ` |
| **Y** | `'/` or `j` | `¥` or `γ` |
| **Z** | `7_` or `>_` | `Ƶ` or `☡` |

**Example: `HACKER`**

| Style | Output |
| :--- | :--- |
| Basic | `H4ck3r` |
| Structural | `\|-\|/-\(\|<[-\|2` |
| Symbolic | `♓₳©₭€®` |

<a id="leet-grammar-and-slang"></a>
## 🔐 Leet Grammar & Slang

Leet also developed its own spelling and grammar conventions:

| Convention | Example | Meaning / origin |
| :--- | :--- | :--- |
| Deliberate typos | `teh`, `pwn` | "the", "own" (p is next to o) |
| `-zor` / `-xor` suffix | `h4xx0r`, `pwnz0r` | Agent noun, "one who hacks/owns" |
| `-age` suffix | `pwnage`, `w00tage` | Noun form of a verb |
| `z` for plural `s` | `w4r3z`, `t00lz` | Warez, tools |
| `!!!1!` / `!!11one` | `w00t!!!11` | Parody of excited, sloppy typing (Shift released early) |
| `x` for `ks`/`cks` | `sux`, `r0x` | Sucks, rocks |
| `ph` for `f` | `phreak`, `phish` | Phone phreaking; later phishing |

---

[🏠 Classical Index](README.md) · [Alternative Alphabets →](alphabets.md)

<a id="see-also"></a>
## 📎 See Also

- [alphabets.md](alphabets.md) - Unicode styles and homoglyphs
- [security.md](security.md) - why leet adds little password strength

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
