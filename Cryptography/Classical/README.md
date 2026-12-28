# 🗝️ Classical Ciphers, Leetspeak & Alternative Alphabets

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Historical ciphers, leetspeak and alternative alphabets, with a Python toolkit**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-Cryptography-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-20_

## 🎯 Purpose

A reference for character replacement and pre-modern cryptography, from leetspeak and Unicode look-alikes to the Vigenère cipher and the one-time pad.

## ⚙️ Function

Charts for every alphabet and cipher covered, methods for building new ones, the statistics used to break them, and a dependency-free Python toolkit.

## 🏆 Goal

Recognize, decode, and explain obfuscated or classically encrypted text (CTFs, OSINT, phishing analysis, filter evasion), and understand the limits of historical ciphers and the strict assumptions behind one-time-pad secrecy.

## 📋 When To Use

- Decoding puzzle, CTF, or OSINT text that uses leet, Morse, Braille, Polybius, etc.
- Analyzing homoglyph phishing domains or filter-evasion attempts
- Teaching the history and fundamentals of cryptanalysis, including wartime systems such as JN-25 and Enigma

From internet slang to mathematically unbreakable encryption, altering text to hide or disguise its meaning has a long history. This section is a reference for character-replacement alphabets (leetspeak, Unicode styles, homoglyphs), classical ciphers, methods for building your own alphabets, and the mathematics used to break them, with charts and a working Python toolkit.

> [!IMPORTANT]
> **Historical and educational content.** Ordinary classical ciphers and obfuscation are unsuitable for real data. A true one-time pad is a special case with strict key requirements; it does not provide authentication. Use the modern algorithms in [algorithms.md](../algorithms.md) and [applied-crypto.md](../applied-crypto.md).

## 📑 Table Of Contents

- [Guides In This Section](#-guides-in-this-section)
- [Quick Reference](#-quick-reference)
- [Python Toolkit](#-python-toolkit)
- [Further Reading](#-further-reading)
- [See Also](#-see-also)

<a id="contents"></a>
## 📂 Guides In This Section

| Guide | What's inside |
| :--- | :--- |
| [Leetspeak (1337)](leetspeak.md) | Leet tiers, basic and advanced replacement charts, and leet grammar and slang. |
| [Alternative Alphabets](alphabets.md) | Unicode styled alphabets, upside-down text, homoglyphs, and signal/tactile/machine encodings (Morse, NATO, Braille, ASCII). |
| [Classical Ciphers](ciphers.md) | Substitution master chart, transposition, Playfair, Vigenère and its variants, and the one-time pad. |
| [Building Your Own Alphabet](build-your-own.md) | Construction methods, keyed alphabets, homophonic substitution, and a design checklist. |
| [Mary, Queen of Scots](mary-queen-of-scots.md) | Nomenclators, the Babington Plot, Phelippes, the 2023 decipherment, and an original practice example. |
| [The Zodiac Ciphers](zodiac-ciphers.md) | How Z408 (1969, by hand) and Z340 (2020, homophonic + transposition with AZdecrypt) were broken, why Z13/Z32 can't be verified, and a toy demo. |
| [JN-25](jn-25.md) | The Japanese Navy's enciphered code: how it worked, additive reuse, the divisible-by-three flaw, the Midway `AF` test, and a tested worked example. |
| [Military Ciphers & Codes](military-ciphers.md) | Zimmermann telegram, ADFGVX, Enigma, Lorenz, PURPLE, SIGABA, M-209, SIGSALY, Navajo code talkers, VENONA and KL-7, with why each held or failed. |
| [Deciphering Workbook](deciphering-workbook.md) | Cipher comparison, affine and Hill arithmetic, reverse transposition, Playfair, Vigenère variants, ADFGVX, rotors, XOR, and exercises. |
| [Cryptanalysis](cryptanalysis.md) | Frequency analysis, n-grams, Kasiski examination, and the Index of Coincidence with a worked key-length attack. |
| [Security Relevance](security.md) | Leet in password cracking, IDN homograph attacks, and filter evasion versus Unicode normalization. |
| [Python toolkit](cipher_toolkit.py) | Dependency-free script for leet, Unicode styles, Caesar/ROT13, Atbash, Vigenère, keyed alphabets and IC analysis. |

**Suggested reading order:** Leetspeak → Alternative Alphabets → Classical Ciphers → Cryptanalysis → Deciphering Workbook → Military Ciphers → JN-25 → Building Your Own → Security Relevance.

<a id="quick-reference"></a>
## ⚡ Quick Reference

| System | Type | Key? | Preserves letter frequency? | Breaks with |
| :--- | :--- | :---: | :---: | :--- |
| Leetspeak | Obfuscation | No | Yes | Reading it / rule lists |
| Unicode styles | Obfuscation | No | Yes | NFKC normalization |
| Homoglyphs | Deception | No | Yes | Confusables skeleton (UTS #39) |
| Morse, Braille, NATO, ASCII | Encoding | No | Yes | Lookup table |
| Caesar / ROT13 | Monoalphabetic | 1–25 | Yes | Brute force (25 tries) |
| Atbash | Monoalphabetic | No | Yes | Recognition |
| Keyword / general substitution | Monoalphabetic | Alphabet | Yes | Frequency analysis |
| Homophonic | Monoalphabetic (many-to-one) | Table | Mostly flattened | N-gram statistics |
| Rail fence / columnar | Transposition | Rails / keyword | Yes (exactly) | Anagramming, brute force |
| Playfair | Polygraphic | 5×5 square | Partially | Digraph frequency |
| Vigenère | Polyalphabetic | Keyword | No (flattened) | Kasiski + IC |
| Superenciphered code (such as JN-25) | Codebook plus additive | Codebook and additive book | No | Reused additives (depth), then codebook recovery |
| One-time pad | Polyalphabetic | Random, message-length | No | Perfect secrecy only with an independent, uniformly random, secret, single-use pad |

<a id="python-toolkit"></a>
## 🐍 Python Toolkit

[`cipher_toolkit.py`](cipher_toolkit.py) is a single Python 3 script with no third-party dependencies. It supports leet, Unicode styles, Caesar/ROT13, Atbash, Vigenère, keyed alphabets, and IC analysis; it does not implement every cipher described in these guides.

```bash
python3 Cryptography/Classical/cipher_toolkit.py leet "hacker" --tier 3     # |-|/-\(|<3|2
python3 Cryptography/Classical/cipher_toolkit.py style "hacker" fraktur     # ℌ𝔄ℭ𝔎𝔈ℜ
python3 Cryptography/Classical/cipher_toolkit.py rot13 "HELLO"              # URYYB
python3 Cryptography/Classical/cipher_toolkit.py vigenere "HIDDEN" KEY      # RMBNIL
python3 Cryptography/Classical/cipher_toolkit.py ic-scan "LXFOPVEFRNHR"     # example Vigenere ciphertext
```

It can also be imported as a module:

Run from the repository root:

```python
import sys; sys.path.insert(0, "Cryptography/Classical")
import cipher_toolkit as ct

ct.style("hacker", "fraktur")          # 'ℌ𝔄ℭ𝔎𝔈ℜ'
ct.keyed_alphabet("ZEBRAS")            # 'ZEBRASCDFGHIJKLMNOPQTUVWXY'
ciphertext = "LXFOPVEFRNHR"  # ATTACKATDAWN encrypted with LEMON
ct.ic_scan(ciphertext, max_len=12)     # [(key_len, avg_ic), ...]
```

<a id="further-reading"></a>
## 📚 Further Reading

* Unicode Technical Standard #39, *Unicode Security Mechanisms*: <https://www.unicode.org/reports/tr39/>
* Hashcat rule-based attack documentation: <https://hashcat.net/wiki/doku.php?id=rule_based_attack>
* David Kahn, *The Codebreakers* (1967; revised 1996)
* Simon Singh, *The Code Book* (1999)
* William F. Friedman, *The Index of Coincidence and Its Applications in Cryptography* (1922)

<a id="related-files"></a>
## 📎 See Also

- [../README.md](../README.md) - Cryptography section index
- [../algorithms.md](../algorithms.md) - modern algorithm reference
- [../applied-crypto.md](../applied-crypto.md) - applied cryptography

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
