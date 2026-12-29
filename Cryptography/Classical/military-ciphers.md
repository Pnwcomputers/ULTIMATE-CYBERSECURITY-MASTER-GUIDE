# 🔐 Military Ciphers & Codes: Enigma, Lorenz, PURPLE, SIGABA & More

_Last reviewed: 2026-12-28 (NSA, CIA, National Archives, NHHC and museum sources reviewed; no machine was simulated and no historical traffic was decrypted)_

**⚡ Jump to:** [At A Glance](#-at-a-glance)

> [!IMPORTANT]
> **Historical and educational content.** None of these systems should protect real data today. For that, use [algorithms.md](../algorithms.md) and [applied-crypto.md](../applied-crypto.md).

[Classical index](README.md) · [JN-25](jn-25.md) · [Cryptanalysis](cryptanalysis.md)

## 🎯 Purpose

A reference to the best-known military and wartime government systems: how each worked, whether it was broken, and what the failure or success teaches. JN-25 has [its own page](jn-25.md).

**On this page:**

- [At A Glance](#at-a-glance)
- [Codes, Ciphers & Superencipherment](#codes-ciphers--superencipherment)
- [World War I](#world-war-i)
- [World War II: Axis Systems](#world-war-ii-axis-systems)
- [World War II: Allied Systems](#world-war-ii-allied-systems)
- [Cold War](#cold-war)
- [Why Systems Failed](#why-systems-failed)
- [What Replaced Them](#what-replaced-them)

<a id="at-a-glance"></a>
## ⚡ At A Glance

| System | User | Era | Type | Outcome |
|---|---|---|---|---|
| [Codes 0075 and 13040](#zimmermann-telegram-germany-1917) | Germany (diplomatic) | WWI | Codebook | 13040 largely recovered by Britain |
| [ADFGX / ADFGVX](#adfgx--adfgvx-germany-1918) | German Army | 1918 | Substitution and transposition | Broken by France, 1918 |
| [Enigma](#enigma-germany) | German armed forces | WWII | Rotor machine | Broken by Poland, then Britain and the U.S. |
| [Lorenz SZ40/42 ("Tunny")](#lorenz-sz4042-tunny-germany) | German Army high command | WWII | Teleprinter stream cipher | Broken by Britain |
| [PURPLE](#purple-japan-diplomatic) | Japanese Foreign Ministry | 1939–1945 | Stepping-switch machine | Broken by the U.S. Army, 1940 |
| [JN-25](jn-25.md) | Japanese Navy | 1939–1945 | Superenciphered code | Partly read, version by version |
| [SIGABA / ECM Mark II](#sigaba--ecm-mark-ii-united-states) | U.S. Army and Navy | WWII–1950s | Rotor machine | No known break in service |
| [M-209](#m-209-united-states) | U.S. forces (tactical) | WWII–Korea | Pin-and-lug machine | Repeatedly broken by Germany |
| [SIGSALY](#sigsaly-allied-voice) | Allied leadership | 1943–1946 | Digitized voice with one-time key | Not broken |
| [Navajo code](#navajo-code-talkers-us-marine-corps) | U.S. Marine Corps | 1942–1945 | Spoken code in Navajo | Not broken |
| [Soviet pads (VENONA)](#venona-soviet-one-time-pads) | Soviet intelligence and diplomats | 1940s | Code plus one-time pad | Partly read because pads were reused |
| [KL-7](#kl-7-adonis-united-states--nato) | U.S. and NATO | 1950s–1983 | Electronic rotor machine | Compromised by spies selling keys |

PURPLE, the Zimmermann codes and the Soviet pads carried diplomatic or intelligence traffic rather than battlefield orders. They are here because they are usually studied alongside military systems.

<a id="codes-ciphers--superencipherment"></a>
## 🔐 Codes, Ciphers & Superencipherment

| Term | Works on | Example |
|---|---|---|
| **Code** | Whole words or phrases, looked up in a book | Code 13040, Navajo codewords |
| **Cipher** | Letters, digits or bits, using a rule and a key | Enigma, ADFGVX |
| **Superenciphered code** | Code groups that are then enciphered | [JN-25](jn-25.md), Soviet pads |

<a id="world-war-i"></a>
## 🔐 World War I

### Zimmermann Telegram (Germany, 1917)

In January 1917 the German foreign minister offered Mexico an alliance if the United States entered the war. The message went from Berlin to Washington in the newer **code 0075**, then on to Mexico in the older **13040**, because the embassy in Mexico did not hold 0075. Britain's Room 40 had recovered most of 13040 and could read nearly all of that copy ([NSA][zimmermann]).

**Lesson:** sending the same message in a strong and a weak system gives it only the weak system's protection. Protocol downgrade attacks exploit the same gap.

### ADFGX & ADFGVX (Germany, 1918)

Fritz Nebel's field cipher first appeared in March 1918. It turned each letter into a pair of coordinates from a keyed square, then scrambled the coordinates with a columnar transposition. Splitting letters this way is called **fractionation**. The letters A, D, F, G and X were picked because they are hard to confuse in Morse. V was added on June 1, giving a 6×6 square with room for digits ([CrypTool][cryptool-adfgvx], [Encyclopedia.com][adfgx-enc]).

French Captain Georges Painvin recovered keys in April and broke the revised version on June 2. The resulting decrypt became known as the "Radiogram of Victory" ([French Ministry of Armed Forces][painvin]).

**Lesson:** combining two weak steps helps, but not if keys and message formats give the analyst repeated material. The [workbook](deciphering-workbook.md) covers known-key decryption.

### Choctaw Code Talkers (U.S. Army, 1918)

The U.S. 142nd Infantry used Choctaw soldiers to pass battle messages in their own language, and the idea was revived in the next war ([National Archives][archives-codetalkers]).

<a id="world-war-ii-axis-systems"></a>
## 🔐 World War II: Axis Systems

### Enigma (Germany)

Pressing a key sent current through a plugboard, three rotors (four in the later U-boat model), a reflector, and back again to light a lamp. At least one rotor moved with every key press, so the substitution kept changing.

| Component | Choices | Count |
|---|---|---|
| Rotor order | 3 chosen from 5 | 60 |
| Rotor start positions | 26³ | 17,576 |
| Plugboard | 10 cables | 150,738,274,937,250 |
| **Combined** | | **about 1.59 × 10²⁰** |

*Calculated for a three-rotor Army machine with known rotors, ignoring ring settings. NSA quotes 3 × 10¹¹⁴ as the theoretical total when the wiring is also unknown ([NSA][enigma]).*

A key space that size did not save it. The attacks went around it:

| Weakness | How it was used |
|---|---|
| Message key sent twice at the start | Let Polish mathematician Marian Rejewski work out the rotor wiring, helped by documents from a French-run source |
| No letter could encrypt to itself, because of the reflector | Rules out wrong positions for a guessed phrase (a **crib**) |
| Predictable messages, such as daily weather reports | Supplied the cribs |
| Plugboard swaps are mutual | Gordon Welchman's diagonal board used this to make the Bombe far more effective |

**Timeline** ([NSA, *Solving the Enigma*][enigma]):

- **1932–1938:** Rejewski, Jerzy Różycki and Henryk Zygalski break Enigma and build the *bomba*.
- **July 25–26, 1939:** Poland shares everything with France and Britain.
- **August 1940:** The first operational Bombe, in NSA's account, arrives at Bletchley Park.
- **February–December 1942:** The four-rotor U-boat network, "Shark", is unreadable for ten months.
- **1943:** U.S. Navy Bombes built in Dayton, Ohio, begin running.

**Lesson:** a huge key space does not make up for structural flaws and operator habits.

### Lorenz SZ40/42, "Tunny" (Germany)

Lorenz was a teleprinter attachment for high-command links, separate from Enigma. Twelve wheels generated a stream of key characters that was added to five-bit teleprinter code, making it an early **stream cipher**.

- **August 1941:** An operator sent two long messages with the same settings. John Tiltman separated them and recovered roughly 4,000 characters of pure key.
- **By January 1942:** Bill Tutte and colleagues had worked out the machine's full structure from that key. No one at Bletchley had seen one ([Times Higher Education][tunny]).
- **February 1944:** Colossus, Tommy Flowers' electronic machine, began operational work, running statistical tests to find wheel settings ([timeline][lorenz-wiki]).

> [!NOTE]
> **Colossus attacked Lorenz, not Enigma.** Enigma was attacked with the electromechanical Bombe.

**Lesson:** one reused key exposed an entire design. The same mistake ruins modern stream ciphers and AES-GCM.

### PURPLE (Japan, Diplomatic)

PURPLE, or the Type B machine, replaced an earlier system called RED in 1939. It used telephone **stepping switches** in place of rotors. It split the alphabet into a group of six letters and a group of twenty, enciphered separately ([UCSD][purple-ucsd]).

That split was the way in. Frank Rowlett's team in William Friedman's Signal Intelligence Service solved the six-letter group first. On September 20, 1940, Genevieve Grotjan found the repeating pattern that opened the other twenty, and a week later the team had two complete decrypts ([U.S. Army INSCOM][purple-army]). They then built a working equivalent without having seen the original ([NSA][purple-nsa]).

Decrypts were distributed under the name MAGIC. PURPLE carried diplomats' messages, not naval operational orders, so reading it did not reveal the Pearl Harbor plan.

**Lesson:** treating some symbols differently from others gives an analyst a smaller problem to solve first.

### JN-25 (Japan, Naval)

A codebook plus reused numerical additives. See the [full JN-25 guide](jn-25.md) for a worked example, the Midway `AF` test and a script.

<a id="world-war-ii-allied-systems"></a>
## 🔐 World War II: Allied Systems

### SIGABA / ECM Mark II (United States)

SIGABA was a rotor machine like Enigma, designed to remove Enigma's main weakness: predictable movement. It had fifteen rotors in three banks of five. Two banks did nothing but control how the main bank stepped, so the motion looked random, and it had no reflector ([overview][sigaba-wiki]).

NSA describes it as the only machine system of the war that no enemy ever broke ([NSA][sigaba]). It was heavy, so it stayed at headquarters and aboard ships, and it served into the 1950s.

**Lesson:** its designers knew how rotor machines were attacked and designed against those attacks.

### M-209 (United States)

A lunchbox-sized mechanical cipher machine designed by Boris Hagelin, used for tactical messages that needed to stay secret for only a day or two ([NSA][m209]). German analysts broke it, and one unit built an electromechanical machine for the job ([HistoCrypt][m209-german]). Captured key lists helped them too ([TICOM report][m209-capture]).

**Lesson:** match protection to how long the information matters. A system good for 48 hours is a poor choice for long-term secrets.

### SIGSALY (Allied Voice)

SIGSALY protected top-level phone calls from July 15, 1943 ([NSA][sigsaly]). It digitized speech with a vocoder and combined it with random key held on matched phonograph records, used once. The earlier A-3 scrambler had been intercepted and understood by Germany from autumn 1941 until SIGSALY replaced it ([Science Museum][scrambled]).

**Lesson:** scrambling is not encryption. SIGSALY worked because it used a true one-time key, at the cost of enormous equipment and careful record distribution.

### Navajo Code Talkers (U.S. Marine Corps)

Twenty-nine Navajo recruits built the original code in 1942. It had two layers: spoken Navajo, and codewords inside it, with Navajo words standing in for military terms and for letters of the alphabet. It grew from 211 terms to 411, and about 400 Navajos served in the program ([CIA][navajo]). The National Archives records a Japanese intelligence chief's admission after the war that it was never broken ([Prologue][navajo-prologue]).

It was also fast, because a trained speaker needed no machine or codebook in the field. The program stayed secret until 1968.

**Lesson:** it is sometimes called "just a language", which misses the second layer. It also depended on a small trusted group and a short war, so it is not a model for security through obscurity.

<a id="cold-war"></a>
## 🔐 Cold War

### VENONA (Soviet One-Time Pads)

Soviet messages were encoded from a codebook and then enciphered with one-time pads, which should have been unbreakable. During the war, the Soviet center that produced the pads apparently issued some pages more than once ([NSA monograph][venona-monograph]).

The U.S. Army began work on February 1, 1943. Richard Hallock made the first break into the traffic that November, and Meredith Gardner was reading parts of messages in 1946 ([NSA][venona]). Only a portion was ever read, and the effort ran until 1980.

**Lesson:** the mathematics held. The factory that printed the keys did not. See [The One-Time Pad](ciphers.md#the-one-time-pad).

### KL-7 "ADONIS" (United States & NATO)

The KL-7 replaced SIGABA in the 1950s and was withdrawn in 1983 ([Crypto Museum][kl7]). Its best-known failure was not mathematical: U.S. warrant officers Joseph Helmich and John Walker each sold maintenance manuals and key lists to the Soviet Union ([Rijmenants][kl7-rijmenants]).

**Lesson:** strong encryption gives no protection against an insider with the keys.

<a id="why-systems-failed"></a>
## ❓ Why Systems Failed

| Cause | Systems | Modern equivalent |
|---|---|---|
| Key material reused | JN-25, Lorenz, Soviet pads | Nonce reuse, repeated keystream |
| Structural flaw | Enigma's reflector, PURPLE's 6/20 split | Weak modes such as AES-ECB |
| Predictable content | Enigma, JN-25 | Known plaintext in fixed formats |
| Weaker parallel channel | Zimmermann telegram | Protocol downgrade |
| Captured or sold keys | M-209, KL-7 | Leaked credentials, insider threat |
| Overconfidence | Enigma, JN-25 | Ignoring signs of compromise |

Few of these systems fell to someone trying every key. SIGABA and SIGSALY, the two machine systems here with no known break, relied on unpredictable stepping or never-reused key, plus tight control of key material.

<a id="what-replaced-them"></a>
## 🔐 What Replaced Them

U.S. National Security Systems now use published algorithms. NSA's **CNSA 2.0** suite calls for AES-256, ML-KEM-1024 for key establishment, ML-DSA-87 for signatures, and SHA-384 or SHA-512 ([NSA FAQ][cnsa]). Security rests on the key rather than on hiding the design. See [Algorithms](../algorithms.md) and the [post-quantum section](../README.md#-post-quantum-cryptography).

## 📚 References

- NSA, [The Zimmermann Telegram][zimmermann] · [Solving the Enigma][enigma] · [SIGABA/ECM][sigaba] · [M-209][m209] · [SIGSALY][sigsaly] · [The Venona Story][venona] · [CNSA 2.0 FAQ][cnsa]
- U.S. Army INSCOM, [SIS breakthrough against PURPLE][purple-army]
- CIA, [Navajo Code Talkers and the Unbreakable Code][navajo]
- National Archives, [Navajo Code Talkers][navajo-prologue] · [Code Talkers records][archives-codetalkers]
- French Ministry of Armed Forces, [Painvin and the Radiogram of Victory][painvin] (in French)
- Crypto Museum, [KL-7][kl7]; Dirk Rijmenants, [TSEC/KL-7][kl7-rijmenants]
- David Kahn, *The Codebreakers* (1967; revised 1996). General background.

## 📎 See Also

- [JN-25](jn-25.md) - worked example and attack script
- [Classical Ciphers](ciphers.md) - the hand ciphers behind these systems
- [Deciphering Workbook](deciphering-workbook.md) - ADFGVX, rotor and reused-pad practice
- [Mary, Queen of Scots](mary-queen-of-scots.md) and [The Zodiac Ciphers](zodiac-ciphers.md) - other case studies

[zimmermann]: https://media.defense.gov/2021/Jun/29/2002751727/-1/-1/0/THE_ZIMMERMANN_TELEGRAM.PDF
[cryptool-adfgvx]: https://www.cryptool.org/en/cto/adfg-v-x
[adfgx-enc]: https://www.encyclopedia.com/politics/encyclopedias-almanacs-transcripts-and-maps/adfgx-cipher
[painvin]: https://www.defense.gouv.fr/drm/actualites/histoire-2-juin-1918-renseignement-militaire-radiogramme-victoire-du-capitaine-painvin
[archives-codetalkers]: https://www.archives.gov/research/native-americans/military/code-talkers
[enigma]: https://www.nsa.gov/portals/75/documents/about/cryptologic-heritage/historical-figures-publications/publications/wwii/solving_enigma.pdf
[tunny]: https://www.timeshighereducation.com/books/the-titans-who-won-key-battle/205862.article
[lorenz-wiki]: https://en.wikipedia.org/wiki/Cryptanalysis_of_the_Lorenz_cipher
[purple-ucsd]: https://mathweb.ucsd.edu/~crypto/Projects/WillGarner/machine.htm
[purple-army]: https://www.dvidshub.net/news/454045/sis-makes-breakthrough-against-japanese-code-20-sep-1940
[purple-nsa]: https://www.nsa.gov/History/National-Cryptologic-Museum/Exhibits-Artifacts/Exhibit-View/Article/2718925/the-magic-of-purple/
[sigaba]: https://www.nsa.gov/History/National-Cryptologic-Museum/Exhibits-Artifacts/Exhibit-View/Article/2719165/sigabaecm/
[sigaba-wiki]: https://en.wikipedia.org/wiki/SIGABA
[m209]: https://www.nsa.gov/portals/75/documents/news-features/declassified-documents/history-today-articles/03%202019/01MAR2019%20Who%20Came%20Up%20With%20This%20Idea.pdf
[m209-german]: https://ecp.ep.liu.se/index.php/histocrypt/article/download/694/600
[m209-capture]: https://archive.org/download/ticom/ConcerningCaptureOfM-209KeyListsByGermans.pdf
[sigsaly]: https://webarchive.library.unt.edu/eot2008/20090114015919/http://www.nsa.gov/publications/publi00019.cfm
[scrambled]: https://blog.sciencemuseum.org.uk/scrambled-phones/
[navajo]: https://www.cia.gov/stories/story/navajo-code-talkers-and-the-unbreakable-code/
[navajo-prologue]: https://www.archives.gov/publications/prologue/2001/winter/navajo-code-talkers.html
[venona]: https://media.defense.gov/2021/Jul/13/2002761786/-1/-1/0/Venona%20Story_2019%20reprint%20version.PDF
[venona-monograph]: https://www.theblackvault.com/documents/nsa/venona/monographs/monograph-2.html
[kl7]: https://www.cryptomuseum.com/crypto/usa/kl7/
[kl7-rijmenants]: https://www.ciphermachinesandcryptology.com/en/kl-7.htm
[cnsa]: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
