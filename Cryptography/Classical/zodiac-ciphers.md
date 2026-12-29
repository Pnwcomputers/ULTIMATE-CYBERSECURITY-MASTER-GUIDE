# 🔐 The Zodiac Ciphers: How Z408 & Z340 Were Broken

_Last reviewed: 2026-12-10 (primary paper, FBI statement coverage and contemporary reporting reviewed; ciphertexts not reproduced here)_

**⚡ Jump to:** [The Four Ciphers At A Glance](#-the-four-ciphers-at-a-glance)

> [!NOTE]
> This page covers the cryptography only. The [case study](../../CaseStudies/zodiac-killer-ciphers.md) covers the history and investigation. The Zodiac murders remain unsolved; nothing here identifies a suspect, and the plaintexts are summarized rather than quoted at length out of respect for the victims.

[Classical index](README.md) · [Cryptanalysis](cryptanalysis.md) · [Case study: the Zodiac ciphers](../../CaseStudies/zodiac-killer-ciphers.md)

## 🎯 Purpose

Explain how the Zodiac ciphers work, and how Z408 and Z340 were solved.

<a id="the-four-ciphers-at-a-glance"></a>
## 🔐 The Four Ciphers At A Glance

| Cipher | Sent | Length | Method (Where Known) | Status |
|---|---|---|---|---|
| **Z408** | July 31, 1969, in three parts to three newspapers | 408 symbols | Homophonic substitution | Solved by Donald and Bettye Harden, received by the *Chronicle* August 8, 1969 |
| **Z340** | November 8, 1969 | 340 symbols, 63 distinct | Homophonic substitution **plus** transposition | Solved December 2020 by David Oranchak, Sam Blake and Jarl Van Eycke; FBI confirmed |
| **Z13** | April 20, 1970 ("My name is —") | 13 symbols | Unknown | Unsolved |
| **Z32** | June 26, 1970, with a marked road map | 32 symbols, 29 distinct | Unknown | Unsolved |

Sources: [Oranchak, Blake & Van Eycke (2024)](https://arxiv.org/abs/2403.17350) · [Foxon, "On the 32-Character Zodiac Cipher"](https://eprint.iacr.org/2023/982.pdf).

<a id="homophonic-substitution-in-one-paragraph"></a>
## 🔐 Homophonic Substitution In One Paragraph

A simple substitution maps each plaintext letter to one symbol, so the most common symbol is probably `E` and [frequency analysis](cryptanalysis.md) breaks it. A **homophonic** cipher gives common letters several symbols ("homophones"), so `E` might be written with any of five different marks. That flattens single-letter frequencies, but it does not hide *which letters follow which*: word patterns, repeated words and two- or three-letter combinations still leak. See [Building Your Own Alphabet](build-your-own.md#homophonic-substitution) for how such keys are built.

<a id="how-z408-was-broken-1969-by-hand"></a>
## 🔐 How Z408 Was Broken (1969, By Hand)

Z408 used about 50 symbols for 26 letters, so it was clearly not a one-to-one substitution. Donald Harden, a Salinas teacher, and his wife Bettye worked on it after it appeared in the newspapers; reports say it took them roughly 20 hours ([Virginia Tech](https://news.vt.edu/articles/2021/02/eng-cryptographer-rdr.html), [History.com](https://www.history.com/news/the-zodiac-ciphers-what-we-know)).

| Technique | How It Applied |
|---|---|
| **Cribs** (guessed plaintext) | Bettye is credited with the two key cribs: guessing the writer would talk about himself and about killing, so words such as `I` and `KILL` were tried against repeated symbol patterns |
| **Pattern words** | A guessed word fixes several symbols at once, which then reveal neighboring words |
| **Iterating** | Each confirmed symbol makes the remaining text easier to read |

Later analysts have noted that the homophones were not used evenly, which left exploitable patterns, and the plaintext's misspellings did not stop the crib-based approach. The final characters of the decryption do not form a clear message and are still debated by hobbyists.

**Lesson:** more symbols do not make a cipher strong if the attacker can guess words.

<a id="why-z340-resisted-for-51-years"></a>
## 🔐 Why Z340 Resisted For 51 Years

Z340 looked like Z408 (similar symbols, 63 distinct ones) but homophonic solvers produced nothing. The reason: the writer had also **transposed** (reordered) the text before or while writing it out, which destroyed the letter-to-letter relationships that homophonic attacks depend on ([Wolfram blog](https://blog.wolfram.com/2021/03/24/the-solution-of-the-zodiac-killers-340-character-cipher/)).

A key clue was the **period-19** pattern: symbols that repeat at a distance of 19 positions occur far more often than chance, which suggests the text was written along diagonals of the 17-column grid (moving down one row and across two columns each step). The pattern was noticed independently by a forum user and by Van Eycke.

<a id="how-z340-was-broken-2020-with-software"></a>
## 🔐 How Z340 Was Broken (2020, With Software)

```mermaid
flowchart LR
    A[Z340 ciphertext] --> B[Generate candidate transpositions: ~650,000 reading orders]
    B --> C[Undo each transposition]
    C --> D[Run homophonic solver: AZdecrypt / ZKDecrypto]
    D --> E{Score by English n-grams}
    E -->|Low| B
    E -->|Promising fragments| F[Look for words typical of the writer's letters]
    F --> G[Refine: split into sections, fix mis-transcribed symbols]
    G --> H[Full plaintext → submitted to FBI Dec 5, 2020]
```

*Original conceptual diagram based on the solvers' published account.*

| Step | Who / What | Detail |
|---|---|---|
| 1. Hypothesis | Oranchak (years of public analysis) | Z340 = transposition + homophonic substitution |
| 2. Search space | Blake | Enumerated more than 650,000 possible reading directions ([Den of Geek](https://www.denofgeek.com/culture/zodiac-killer-code-cracked-after-51-years/)) |
| 3. Solver | Van Eycke's **AZdecrypt** | Hill-climbing homophonic solver that scores candidate keys by how English-like the output is; updated to handle transposition options ([Popular Science](https://www.popsci.com/technology/zodiac-letter-decode/)) |
| 4. Breakthrough | Fragments in late 2020 | Phrases resembling the writer's known letters appeared in the output |
| 5. Structure | Analysis of fragments | The message was split into sections; the first two used the diagonal reading order, and the final section did not |
| 6. Verification | FBI | Solution submitted December 5, 2020; FBI San Francisco confirmed publicly on December 11, 2020 ([The Register](https://www.theregister.com/2020/12/12/zodiac_killers_cipher_solved/)) |

The decrypted message taunts police and the public, rejects a TV-show caller who claimed to be the killer, and repeats ideas from Z408 about "slaves" in an afterlife. It does **not** contain a name. The full method is documented in the solvers' paper on [arXiv (2024)](https://arxiv.org/abs/2403.17350).

### How Hill-Climbing Solvers Work

1. Start with a random key (each symbol mapped to a letter).
2. Decrypt and score the text with n-gram statistics (how often each 4- or 5-letter sequence appears in real English).
3. Change one symbol's mapping. Keep the change if the score improves; occasionally accept a worse score to escape dead ends (simulated annealing).
4. Repeat millions of times; restart from new random keys.

This works on homophonic ciphers because, once the text is in the right order, English n-grams emerge as the key improves. If the order is wrong, no key produces English, which is why Z340 failed until the transposition was undone.

<a id="why-z13--z32-are-probably-unsolvable"></a>
## ❓ Why Z13 & Z32 Are Probably Unsolvable

Claude Shannon's **unicity distance** is roughly the minimum ciphertext length needed for only one meaningful plaintext to fit. For substitution ciphers with large keys, it is far longer than 13 or 32 characters. With so little text, many different keys produce plausible English, so a "solution" cannot be verified from the ciphertext alone.

| Cipher | Problem |
|---|---|
| Z13 | 13 symbols can fit many names; claimed solutions (including a widely reported 2021 claim) have not been confirmed by investigators ([Slashdot summary](https://yro.slashdot.org/story/21/06/27/0351237/french-engineer-claims-hes-solved-the-zodiac-killers-final-code)) |
| Z32 | Paired with a road map marking Mount Diablo and a hint about a setting; researchers continue to propose approaches ([Foxon 2023](https://eprint.iacr.org/2023/982.pdf)), but no solution is confirmed |

Treat any new claim as unverified unless it explains the method, works on the whole ciphertext without arbitrary choices, and is confirmed by investigators.

<a id="try-it-a-toy-homophonic--diagonal-cipher"></a>
## 🏋️ Try It: A Toy Homophonic + Diagonal Cipher

This original example shows why transposition hides homophonic patterns. It uses invented plaintext and its own random key, not the Zodiac key.

```python
#!/usr/bin/env python3
"""Toy homophonic substitution plus diagonal transposition (educational)."""
import random
from collections import Counter

random.seed(7)
PLAIN = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOGTHEQUICKBROWNFOX"
# Give common letters several homophones (numbers stand in for symbols)
key, nxt = {}, 0
for ch in sorted(set(PLAIN)):
    n = 3 if ch in "ETOHRU" else 1
    key[ch] = list(range(nxt, nxt + n))
    nxt += n

cipher = [random.choice(key[ch]) for ch in PLAIN]

def bigram_repeats(seq):
    """Count repeated adjacent pairs, the kind of leak solvers exploit."""
    pairs = Counter(zip(seq, seq[1:]))
    return sum(c - 1 for c in pairs.values() if c > 1)

# Write the ciphertext into a 6-column grid along diagonals
COLS = 6
rows = (len(cipher) + COLS - 1) // COLS
grid = [[None] * COLS for _ in range(rows)]
positions = sorted(((r, c) for r in range(rows) for c in range(COLS)),
                   key=lambda rc: ((rc[1] - rc[0]) % COLS, rc[0]))
for sym, (r, c) in zip(cipher, positions):
    grid[r][c] = sym
transposed = [s for row in grid for s in row if s is not None]

print("Repeated bigrams before transposition:", bigram_repeats(cipher))
print("Repeated bigrams after transposition: ", bigram_repeats(transposed))
```

Run it and compare the counts: the transposed text usually shows fewer repeated adjacent pairs, which is the signal a homophonic solver needs. Undo the transposition and the signal returns.

<a id="exercises"></a>
## 🏋️ Exercises

1. Change `COLS` and the diagonal step. Which settings hide the most repeated pairs?
2. Encrypt your own paragraph with [the toolkit](cipher_toolkit.py) and a homophonic key, then try to break it with cribs only.
3. Explain in two sentences why a 13-character cipher cannot be confirmed solved without outside evidence.

<a id="sources"></a>
## 📚 References

- Oranchak, Blake & Van Eycke, ["The Solution of the Zodiac Killer's 340-Character Cipher"](https://arxiv.org/abs/2403.17350), arXiv, 2024
- [The Register: FBI confirms Z340 solution (2020)](https://www.theregister.com/2020/12/12/zodiac_killers_cipher_solved/) · [The Register: solvers' paper (2024)](https://www.theregister.com/2024/04/04/zodiac_killer_code/)
- [Wolfram blog: Sam Blake on the solution (2021)](https://blog.wolfram.com/2021/03/24/the-solution-of-the-zodiac-killers-340-character-cipher/) · [Popular Science](https://www.popsci.com/technology/zodiac-letter-decode/) · [Virginia Tech](https://news.vt.edu/articles/2021/02/eng-cryptographer-rdr.html)
- [History.com: Craig P. Bauer on the Zodiac ciphers](https://www.history.com/news/the-zodiac-ciphers-what-we-know)
- Foxon, ["On the 32-Character Zodiac Cipher"](https://eprint.iacr.org/2023/982.pdf), IACR ePrint 2023/982
- [Klaus Schmeh's Cipherbrain on the solution](https://scienceblogs.de/klausis-krypto-kolumne/readers-of-this-blog-solve-zodiac-killer-message-after-51-years/)

## 📎 See Also

- [Cryptanalysis](cryptanalysis.md)
- [The Zodiac Killer Ciphers (1969–2020)](../../CaseStudies/zodiac-killer-ciphers.md)
- [Building Your Own Alphabet](build-your-own.md)
- [Military Ciphers & Codes: Enigma, Lorenz, PURPLE, SIGABA & More](military-ciphers.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
