# 🛡️ Security Relevance

_Last reviewed: 2026-11-20_

> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized security
> testing, education, and defensive research. Test only systems you own or where
> you have documented, explicit authorization within scope. Unauthorized testing
> may violate computer-crime laws, contracts, or acceptable-use policies; laws
> vary by jurisdiction. See [LEGAL.md](../../LEGAL.md).

> [!IMPORTANT]
> **Historical and educational content.** Nothing in this section is secure for real
> data. For protecting information, use the modern algorithms in
> [algorithms.md](../algorithms.md) and [applied-crypto.md](../applied-crypto.md).

[← Cryptanalysis](cryptanalysis.md) · [🏠 Classical Index](README.md)

## 🎯 Purpose

Explain how character substitution affects passwords, domain names and content filters, and how to defend against it.

Leet in password cracking, IDN homograph attacks, and filter evasion versus Unicode normalization.

<a id="leet-in-passwords"></a>
## 🔑 Leet In Passwords

Leet substitutions should not be treated as meaningful password strength: cracking tools can apply them automatically as **rules** to every word in a wordlist. Hashcat's upstream repository includes [`leetspeak.rule`](https://github.com/hashcat/hashcat/blob/master/rules/leetspeak.rule), [`unix-ninja-leetspeak.rule`](https://github.com/hashcat/hashcat/blob/master/rules/unix-ninja-leetspeak.rule), and [`Incisive-leetspeak.rule`](https://github.com/hashcat/hashcat/blob/master/rules/Incisive-leetspeak.rule):

```bash
# Authorized lab example for NTLM hashes only; mode 1000 is NTLM.
hashcat -a 0 -m 1000 hashes.txt wordlist.txt -r rules/unix-ninja-leetspeak.rule
```

Choose the mode that matches the hash format; Hashcat's [example-hash reference](https://hashcat.net/wiki/doku.php?id=example_hashes) lists mode 1000 for NTLM. A leet-styled password such as `P@55w0rd` may still match a wordlist entry after common rule transformations, so substitutions alone do not make a password strong. Prefer long, unique passwords generated and stored by a password manager.

<a id="homograph-idn-attacks"></a>
## ⚔️ Homograph (IDN) Attacks

Internationalized Domain Names (IDNs) allow Unicode labels, which can be visually confusable with other names. A look-alike can use mixed scripts or be written entirely in one script; for example, a Cyrillic-only label such as `ѕсоре` can resemble Latin `scope`. Preserve the original Unicode hostname and its canonical ASCII/Punycode form (A-label), then assess both using an IDN policy appropriate to the application.

* Browser display behavior depends on client and context; do not rely on every suspicious label being shown in **Punycode** (`xn--...`). IDN processing commonly converts A-labels back to Unicode for display.
* Check script restrictions, mixed-script and **whole-script confusables**, registry/TLD context and known-good allowlists. A mixed-script-only check will miss some look-alikes.
* Unicode [UTS #39](https://www.unicode.org/reports/tr39/) defines confusable-detection mechanisms, including skeletons. A skeleton match is a review signal, not proof of spoofing; legitimate internationalized names can also be flagged.
* Do not replace the identifier with a confusable skeleton for routing, authentication or authorization. Keep the original and canonical forms for comparison and audit.

![Unicode IDN risk assessment flow from original hostname to contextual review](../../assets/diagrams/unicode-idn-risk-assessment.svg)

*Keep the submitted Unicode hostname and canonical ASCII/Punycode form; use script and confusable checks as context signals, not as replacements for the identifier.*

<a id="filter-evasion-and-normalization"></a>
## ⚔️ Filter Evasion & Normalization

Content filters often apply **Unicode NFKC normalization** before matching. It folds many styled alphabets back to plain ASCII, but not all of them:

| Input | After NFKC | Caught by filter? |
| :--- | :--- | :---: |
| Fullwidth `ＨＡＣＫ` | `HACK` | ✅ |
| Circled `ⒽⒶⒸⓀ` | `HACK` | ✅ |
| Fraktur / Bold / Script / Double-struck | `HACK` | ✅ |
| Small caps `ʜᴀᴄᴋ` | `ʜᴀᴄᴋ` (unchanged) | ❌ |
| Cyrillic homoglyphs `НАСК` | `НАСК` (unchanged) | ❌ |
| Leet `H4CK` | `H4CK` (unchanged) | ❌ |

There is no universal normalization chain that safely detects every evasion. For identifier checks, retain the submitted value and compute documented comparison forms separately. Use Unicode confusable checks as a risk signal; treat leet substitutions as context-specific heuristics. Tune against legitimate language and identifiers, test false positives and bypass cases, and never use a normalized or confusable skeleton as the identity or authorization value.

```python
import unicodedata
unicodedata.normalize("NFKC", "ＨＡＣＫ")   # -> 'HACK'
unicodedata.normalize("NFKC", "ʜᴀᴄᴋ")       # -> 'ʜᴀᴄᴋ' (unchanged)
```

---

[← Cryptanalysis](cryptanalysis.md) · [🏠 Classical Index](README.md)

<a id="see-also"></a>
## 📎 See Also

- [../applied-crypto.md](../applied-crypto.md) - correct password storage
- [../../Documentation/hcxtoolshashcat.md](../../Documentation/hcxtoolshashcat.md) - hashcat rule-based attacks in practice
- [../../Tradecraft/osint-threat-intel.md](../../Tradecraft/osint-threat-intel.md) - lookalike-domain discovery with dnstwist
- [../../AI/offensive_ai.md](../../AI/offensive_ai.md) - homoglyph attacks against ML filters
- [../../GLOSSARY.md](../../GLOSSARY.md) - acronyms

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
