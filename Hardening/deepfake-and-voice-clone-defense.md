# 🛡️ Deepfake & Voice-Clone Defense

*Part of [Hardening & Defensive Baselines](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

<a id="purpose"></a>
## 🎯 Purpose

Prepare staff and processes for AI-generated voice and video impersonation, which defeats the old advice to "call them" or "check it's really them on video."

<a id="why-it-matters"></a>
## ❓ Why It Matters

- In early 2024, an employee in engineering firm Arup's Hong Kong office joined a video call in which the CFO and colleagues were all deepfakes, then made 15 transfers totaling about $25 million ([WEF interview with Arup's CIO](https://www.weforum.org/stories/2024/07/deepfake-ai-cybercrime-arup/), [Fortune](https://fortune.com/europe/2024/05/17/arup-deepfake-fraud-scam-victim-hong-kong-25-million-cfo/)).
- In May 2025 the FBI warned of a campaign using AI-generated voice messages that impersonated senior U.S. officials to get access to personal accounts ([ITPro](https://www.itpro.com/uk/security/the-fbi-says-hackers-are-using-ai-voice-clones-to-impersonate-us-government-officials)).
- The FBI's 2025 Internet Crime Report counted more than 22,000 complaints referencing AI, with about $893 million in losses ([iTnews](https://www.itnews.com.au/news/ai-assisted-fraud-makes-big-debut-in-fbis-cybercrime-stats-624819)).
- A voice clone needs only a short public sample: a voicemail greeting, a webinar or a social-media video.

<a id="principle-verify-the-request-not-the-face-or-voice"></a>
## ✅ Principle: Verify The Request, Not The Face Or Voice

Detection tools help but are unreliable and lag the generators. The durable defense is a process in which no single call, message or meeting can move money, data or access.

```mermaid
flowchart TD
    A[Urgent request by call, video or message] --> B{Involves money, credentials, data or access?}
    B -->|No| C[Proceed normally]
    B -->|Yes| D[Pause: do not act in the same channel]
    D --> E[Contact the person on a number or account already on file]
    E --> F{Confirmed?}
    F -->|Yes| G[Second approver signs off, then act]
    F -->|No or unreachable| H[Refuse & report to IT/security]
```

*Original conceptual diagram. For requests involving money, credentials, data or access, pause and verify through a previously established contact channel. If confirmed, obtain the required second approval before acting; otherwise refuse and report. Requests that do not involve those sensitive actions follow normal procedures, including reporting suspicious communications.*

<a id="controls"></a>
## 🛡️ Controls

| Control | How |
|---|---|
| **Out-of-band callback** | Call back using the directory or vendor master file, never a number given in the request |
| **Two-person approval** | Payments, bank-detail changes and new payees above a threshold need two people |
| **Shared verification phrase** | Executives and finance agree on a phrase or question that is never written in email or chat; change it if exposed |
| **Help-desk identity checks** | MFA resets and password resets require verification that a voice cannot fake (manager approval, in-person ID, or a verified callback) |
| **"Permission to slow down"** | Leadership states in writing that no one will be penalized for delaying an urgent request to verify it |
| **Limit public voice and video samples** | Executives' voicemail greetings can use a generic message; review what is posted publicly |
| **Meeting hygiene** | Treat unexpected calls from new accounts or external tenants as unverified, even if names match |

<a id="spotting-possible-fakes-supporting-signals-only"></a>
## 📡 Spotting Possible Fakes (Supporting Signals Only)

None of these is proof either way:

- Pressure, secrecy, or a reason you cannot call back ("I'm about to board a flight")
- The person avoids questions only they would know
- Audio and video slightly out of sync, odd lighting at the edges of the face, or a voice that sounds flat on emotion
- A new phone number, chat account or meeting link

<a id="tabletop-exercise"></a>
## 🏋️ Tabletop Exercise

A fictional CFO calls the accounts-payable clerk on video, asking for an urgent wire to close an acquisition, and says not to tell anyone. Walk through: Who does the clerk call? What number? Who is the second approver? What gets logged? Use the [tabletop exercise guide](../IncidentResponse/Recovery/exercises-tabletop-and-functional.md) format. Do not create a deepfake of a real colleague for training without their written consent.

<a id="sources"></a>
## 📚 References

- [WEF: Arup CIO on the deepfake fraud](https://www.weforum.org/stories/2024/07/deepfake-ai-cybercrime-arup/) · [Fortune (2024)](https://fortune.com/europe/2024/05/17/arup-deepfake-fraud-scam-victim-hong-kong-25-million-cfo/)
- [ITPro on the FBI voice-clone warning (2025)](https://www.itpro.com/uk/security/the-fbi-says-hackers-are-using-ai-voice-clones-to-impersonate-us-government-officials)
- [iTnews on AI in the FBI IC3 2025 report](https://www.itnews.com.au/news/ai-assisted-fraud-makes-big-debut-in-fbis-cybercrime-stats-624819)

<a id="related-guides"></a>
## 📎 See Also

- [Email Authentication & BEC Defense](./email-authentication-and-bec.md)
- [Security Awareness & Phishing Simulation](./security-awareness-and-phishing-simulation.md)
- [Offensive AI](../AI/offensive_ai.md)
- [Zphisher: Phishing Framework Analysis, Detection & Safe Awareness Labs](../Tradecraft/zphisher-threat-analysis.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
