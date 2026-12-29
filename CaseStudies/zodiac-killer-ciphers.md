# 🔐 The Zodiac Killer Ciphers (1969–2020)

*Part of the [Cybersecurity Case Studies](./README.md) · [History of Cybersecurity & Landmark Investigations](./history-of-cybersecurity.md)*

**Source review:** December 10, 2026. The solvers' peer-reviewable paper, FBI statement coverage and contemporary and retrospective reporting were reviewed. No ciphertext was re-solved for this page.

> [!NOTE]
> The Zodiac murders remain an open investigation. This case study is about the ciphers and how they were broken, not about suspects. Plaintexts are summarized, not reproduced in full, out of respect for the victims and their families. For the cryptographic detail, see [How Z408 & Z340 Were Broken](../Cryptography/Classical/zodiac-ciphers.md).

**Case type:** Criminal investigation; classical cryptography, crowdsourced cryptanalysis and evidence verification.

## 🎯 Purpose

Study the history of the Zodiac ciphers, how they were solved, and the security lessons they hold.

<a id="historical-context"></a>
## 🕰️ Historical Context

Between December 1968 and October 1969, a killer who later called himself "Zodiac" attacked people in the San Francisco Bay Area. Investigators have linked five deaths to the case. In letters to Bay Area newspapers he sent four ciphers, claimed further killings and taunted police. The case has never been closed ([The Register](https://www.theregister.com/2024/04/04/zodiac_killer_code/), [A&E](https://www.aetv.com/real-crime/zodiac-killer-messages)).

<a id="timeline"></a>
## 🕰️ Timeline

| Date | Event |
|---|---|
| July 31, 1969 | Z408 mailed in three parts to the *Vallejo Times-Herald*, *San Francisco Examiner* and *San Francisco Chronicle*, with a demand that they be published |
| August 1, 1969 | Newspapers publish Z408 |
| August 8, 1969 | The *Chronicle* receives a solution from Donald and Bettye Harden of Salinas |
| November 8, 1969 | Z340 mailed to the *Chronicle*; published November 12 |
| April 20, 1970 | Z13 ("My name is —") mailed |
| June 26, 1970 | Z32 mailed with a Phillips 66 road map marking Mount Diablo |
| 2000s–2010s | David Oranchak and online communities build tools, publish analysis of Z340 and test thousands of proposed solutions |
| Late 2010s–2020 | Forum users and Van Eycke identify the period-19 pattern; Sam Blake, responding to Oranchak's public analysis, enumerates about 650,000 reading orders, run through AZdecrypt and ZKDecrypto |
| December 5, 2020 | The three submit the Z340 solution to the FBI |
| December 11, 2020 | FBI San Francisco publicly acknowledges the cipher was solved by private citizens |
| March 2024 | The solvers publish their full method on arXiv |

Sources: [Oranchak, Blake & Van Eycke (2024)](https://arxiv.org/abs/2403.17350) · [The Register (2020)](https://www.theregister.com/2020/12/12/zodiac_killers_cipher_solved/) · [Anchorage Daily News / Washington Post](https://www.adn.com/nation-world/2020/12/11/the-zodiac-killer-sent-a-cipher-51-years-ago-a-team-of-amateur-codebreakers-just-cracked-it/).

<a id="what-each-cipher-revealed"></a>
## 🔐 What Each Cipher Revealed

| Cipher | Outcome | Investigative Value |
|---|---|---|
| Z408 | Solved in about a week; describes the writer's motives and claims victims would serve him in an afterlife | Confirmed the writer's mindset; no name or location |
| Z340 | Solved after 51 years; taunts investigators, rejects a TV-show caller who claimed to be the killer, repeats afterlife themes | No name; helped settle decades of false "solutions" |
| Z13 | Unsolved; too short to verify any answer | Claimed solutions remain unconfirmed |
| Z32 | Unsolved; tied to a map and a bomb threat | No confirmed solution |

<a id="analysis"></a>
## 📊 Analysis

### The First Break Was Human

The Hardens were hobbyists, not professional codebreakers. They used **cribs**, guesses about what the writer would say, to unlock the symbols. Z408's large symbol set looked intimidating, but a homophonic cipher still leaks word structure. See the [cryptography page](../Cryptography/Classical/zodiac-ciphers.md#how-z408-was-broken-1969-by-hand).

### The Second Break Needed Computing And A Community

Z340 combined homophonic substitution with **transposition**, which removed the patterns that worked on Z408. It fell only when three people with different skills combined:

| Contributor | Location | Contribution |
|---|---|---|
| David Oranchak | United States (software developer) | Years of public analysis and videos; the transposition-plus-homophonic hypothesis; coordinating with the FBI |
| Sam Blake | Australia (applied mathematician) | Systematic enumeration of hundreds of thousands of possible reading orders |
| Jarl Van Eycke | Belgium (programmer) | AZdecrypt, a fast homophonic solver, extended to test transposition options |

The solvers have stressed that they built on decades of community work, including the people who first spotted the period-19 pattern ([The Register, 2024](https://www.theregister.com/2024/04/04/zodiac_killer_code/)).

### Verification Mattered As Much As The Solution

Over 51 years, "hundreds, if not thousands" of Z340 solutions were proposed. The 2020 solution was accepted because it:

1. Explained the method, not just the answer
2. Applied one consistent key and reading order to the whole cipher
3. Produced phrasing consistent with the writer's other letters
4. Was confirmed by the FBI, which held the original evidence

The same standard is why claimed Z13 and Z32 solutions, such as a widely reported 2021 claim, are treated as unverified.

<a id="security-lessons"></a>
## 🎓 Security Lessons

```mermaid
flowchart TD
    A[Cipher looks complex: many symbols] --> B{Does it hide structure?}
    B -->|No: word patterns leak| C[Broken with cribs in days]
    B -->|Yes: transposition added| D[Resists for decades]
    D --> E[Falls to computing power + collaboration]
    E --> F[Lesson: security must rest on keys, not on secrecy of the method]
```

*Original conceptual diagram.*

| Lesson | Modern Equivalent |
|---|---|
| A large symbol set is not strength | Long passwords built from predictable words are still guessable |
| Combining two weak methods buys time, not security | Layered home-made encryption is no substitute for a vetted algorithm such as AES |
| Attackers eventually get more computing power | Plan for future cryptanalysis, as with the [post-quantum migration](../Cryptography/README.md) |
| Short messages can be unverifiable | Short codes and PINs need rate limiting, because guesses can't be ruled out by content |
| Crowds can solve what individuals cannot | Bug bounty and coordinated disclosure programs |
| Claims need verification against original evidence | Incident findings must be reproducible and tied to preserved evidence |

<a id="offline-tabletop-exercise"></a>
## 🏋️ Offline Tabletop Exercise

A team receives a short, symbol-based message that may relate to a threat. Decide: what you would preserve (originals, envelopes, scans), who may work on copies, how you would evaluate claimed solutions from the public, and what evidence would make you accept one. Write a short decision record. Use invented ciphertext only.

<a id="sources--further-reading"></a>
## 📚 Sources & Further Reading

- Oranchak, Blake & Van Eycke, ["The Solution of the Zodiac Killer's 340-Character Cipher"](https://arxiv.org/abs/2403.17350), arXiv, 2024
- [The Register: FBI confirms Z340 solved (December 2020)](https://www.theregister.com/2020/12/12/zodiac_killers_cipher_solved/) · [The Register: solvers' paper (April 2024)](https://www.theregister.com/2024/04/04/zodiac_killer_code/)
- [Anchorage Daily News (Washington Post) on the solution and FBI statement](https://www.adn.com/nation-world/2020/12/11/the-zodiac-killer-sent-a-cipher-51-years-ago-a-team-of-amateur-codebreakers-just-cracked-it/)
- [History.com: Craig P. Bauer, "The Zodiac Ciphers: What We Know"](https://www.history.com/news/the-zodiac-ciphers-what-we-know)
- [Discover Magazine: how mathematicians cracked Z340](https://www.discovermagazine.com/how-mathematicians-cracked-the-zodiac-killers-cipher-43137)
- Foxon, ["On the 32-Character Zodiac Cipher"](https://eprint.iacr.org/2023/982.pdf), IACR ePrint 2023/982

<a id="related-guides--comparisons"></a>
## 📎 See Also

- [How Z408 & Z340 Were Broken](../Cryptography/Classical/zodiac-ciphers.md), the full cryptographic walkthrough
- [Mary, Queen of Scots](../Cryptography/Classical/mary-queen-of-scots.md), another historical cipher solved centuries later with computing and collaboration
- [Classical Cryptanalysis](../Cryptography/Classical/cryptanalysis.md)
- [Stalking the Wily Hacker](./stalking-the-wily-hacker.md), on amateur persistence and evidence in an investigation
- [Evidence & Chain of Custody template](../Templates/evidence-and-chain-of-custody.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
