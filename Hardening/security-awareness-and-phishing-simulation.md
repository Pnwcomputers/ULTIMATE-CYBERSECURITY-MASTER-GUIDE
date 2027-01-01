# 🎣 Security Awareness & Phishing Simulation

*Part of [Hardening & Defensive Baselines](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

> [!IMPORTANT]
> Training is one layer, not the main defense. An eight-month randomized trial with more than 19,500 UC San Diego Health employees found no meaningful link between completing annual awareness training and failing simulated phishing, and only a small improvement from embedded "you clicked" training. Most people spent a minute or less on the training page ([UC San Diego](https://today.ucsd.edu/story/cybersecurity-training-programs-dont-prevent-employees-from-falling-for-phishing-scams), [paper](https://sysnet.ucsd.edu/~voelker/pubs/phishtrain-oakland25.pdf)). Put technical controls first and design training to change specific behaviors.

<a id="purpose"></a>
## 🎯 Purpose

Run an awareness program that measurably changes the few behaviors that matter (reporting, verifying payment requests, not reusing passwords), without the "gotcha" culture that makes staff stop reporting.

<a id="technical-controls-come-first"></a>
## 🛡️ Technical Controls Come First

These stop attacks that training will not:

| Control | Why |
|---|---|
| Phishing-resistant MFA (passkeys, FIDO2 security keys) | A stolen password or one-time code is useless to the attacker ([guide](../Cloud/Identity/phishing-resistant-authentication.md)) |
| Password manager | Autofill only works on the real domain, so a look-alike site gets nothing |
| Email authentication and filtering | [Email Authentication & BEC](./email-authentication-and-bec.md) |
| Attachment and link sandboxing, ASR rules | [Windows Endpoint Hardening](./windows-endpoint-hardening.md) |
| Payment-change verification process | Stops BEC and [deepfake](./deepfake-and-voice-clone-defense.md) requests regardless of how convincing they are |

<a id="behaviors-to-train"></a>
## 🛡️ Behaviors To Train

For a visual explanation of how reported messages, suspected credential or session exposure, and suspected execution lead to different defensive actions, see the [phishing response triage diagram](../PlayBooks/sop_phishing_analysis.md#1--triage--containment).

Focus on a short list and repeat it:

| Behavior | What "Good" Looks Like |
|---|---|
| **Report** | One-click report button; a thank-you every time, even for false alarms |
| **Verify money and access requests** | Call back on a known number before changing bank details, buying gift cards or resetting MFA |
| **Protect credentials** | Use the password manager; never approve an MFA prompt you did not start |
| **Handle data** | Know which data is sensitive and where it may be shared |
| **Lost device or "I clicked"** | Report immediately; no punishment for honest, quick reports |

<a id="program-design"></a>
## 💻 Program Design

| Element | Recommendation |
|---|---|
| Frequency | Short (5–10 minute) sessions spread through the year rather than one long annual course |
| Content | Your own real examples (sanitized), relevant to each role: finance gets BEC, IT gets help-desk impersonation |
| Simulations | Optional, and only if paired with easy reporting; never use lures that exploit real distress (layoffs, bonuses, health scares) |
| Metrics | Track **report rate** and **time to first report**, not only click rate |
| Culture | No public shaming; repeated clickers get support, not punishment |
| Compliance | Keep records: some regulations and most cyber-insurance applications ask for proof of training |

<a id="running-a-phishing-simulation-if-you-choose-to"></a>
## 🧪 Running A Phishing Simulation (If You Choose To)

| Step | Action |
|---|---|
| 1 | Get written approval from leadership and HR; agree on what happens to the results |
| 2 | Allow-list the simulation platform in your mail filter so tests are delivered |
| 3 | Start with a baseline campaign, then vary themes and difficulty |
| 4 | Measure clicks, credential submissions **and** reports |
| 5 | Share aggregate results; recognize good reporters |
| 6 | Feed lessons into technical controls (for example, block the file type that worked) |

Open-source option for a lab: GoPhish. Commercial platforms bundle training content. Only send simulations to people in your organization with authorization; see [LEGAL.md](../LEGAL.md).

<a id="measuring-success"></a>
## 📊 Measuring Success

| Metric | Good Direction |
|---|---|
| Report rate on simulations and real phish | Up |
| Median time from delivery to first report | Down |
| Payment-change requests verified by callback | 100% |
| Real incidents involving a reused or phished password | Down |

<a id="sources"></a>
## 📚 References

- [UC San Diego news release (2025)](https://today.ucsd.edu/story/cybersecurity-training-programs-dont-prevent-employees-from-falling-for-phishing-scams) · [Ho et al., "Understanding the Efficacy of Phishing Training in Practice," IEEE S&P 2025](https://sysnet.ucsd.edu/~voelker/pubs/phishtrain-oakland25.pdf) · [UChicago summary](https://cs.uchicago.edu/news/new-study-reveals-gaps-in-common-types-of-cybersecurity-training/)

<a id="related-guides"></a>
## 📎 See Also

- [Phishing Analysis SOP](../PlayBooks/sop_phishing_analysis.md)
- [Deepfake & Voice-Clone Defense](./deepfake-and-voice-clone-defense.md)
- [Security Training Lab Pathways](../PlayBooks/security-training-lab-pathways.md)
- [Seeker: Browser Geolocation Abuse, Privacy & Detection](../Tradecraft/seeker-geolocation-threat-analysis.md)
- [Zphisher: Phishing Framework Analysis, Detection & Safe Awareness Labs](../Tradecraft/zphisher-threat-analysis.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
