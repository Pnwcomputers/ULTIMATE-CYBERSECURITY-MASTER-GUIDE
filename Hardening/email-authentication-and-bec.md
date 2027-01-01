# 📧 Email Authentication & BEC Defense

*Part of [Hardening & Defensive Baselines](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

> [!NOTE]
> DMARC was updated in May 2026. [RFC 9989](https://datatracker.ietf.org/doc/rfc9989/) obsoletes RFC 7489, with aggregate and failure reporting split into RFC 9990 and RFC 9991. Existing `v=DMARC1` records keep working; a few tags changed (see [What Changed In 2026](#what-changed-in-2026)). Not every receiver has adopted the new rules yet.

<a id="purpose"></a>
## 🎯 Purpose

Help receivers identify unauthorized use of your visible From domain, support delivery of legitimate mail, and add the business-process controls that catch the payment-fraud emails authentication cannot stop.

<a id="why-it-matters"></a>
## ❓ Why It Matters

Business email compromise (BEC) was the second-largest loss category in the FBI's 2025 Internet Crime Report, at about $3 billion, mostly through wire transfers ([IC3 2025 report coverage](https://cyberscoop.com/fbi-internet-crime-complaint-center-annual-cybercrime-report/)). Many BEC emails carry no malware or links, so filters miss them. Aligned domain authentication helps receivers identify unauthorized use of your exact visible From domain; it does not detect every spoof, compromised mailbox, or look-alike domain. You need both technical and process controls.

<a id="how-the-pieces-fit"></a>
## 🖨️ How The Pieces Fit

![DMARC evaluation: either aligned SPF or aligned DKIM can pass; both outcomes feed local message handling and optional aggregate reporting](../assets/diagrams/hardening-dmarc-evaluation-reporting.svg)

*Original conceptual diagram of receiver evaluation when a DMARC policy applies and authentication checks complete. A pass does not guarantee delivery; receivers also weigh reputation and content.*

Sender Policy Framework (SPF) checks sending authorization for the MAIL FROM domain. DomainKeys Identified Mail (DKIM) verifies a signature for a signing domain. Domain-based Message Authentication, Reporting, and Conformance (DMARC) passes when at least one authenticated domain aligns with the visible From domain; otherwise it fails in this completed-check scenario. A receiver decides local handling independently and may use the published policy on failure. If requested and sent, aggregate reports to the `rua=` destination can include both passing and failing messages. No applicable policy or errors preventing completion are distinct cases, not automatic failures. See [RFC 9989, Sections 5.3–5.4](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.4) and [RFC 9990, Section 3.1](https://www.rfc-editor.org/rfc/rfc9990.html#section-3.1).

| Control | Standard | What It Proves | What It Does Not Prove |
|---|---|---|---|
| SPF | [RFC 7208](https://datatracker.ietf.org/doc/html/rfc7208) | The sending IP is authorized for the envelope (MAIL FROM) domain | That the visible From address is genuine |
| DKIM | [RFC 6376](https://datatracker.ietf.org/doc/html/rfc6376) | A domain signed the message and the signed parts were not altered | That the signing domain matches the From address |
| DMARC | [RFC 9989](https://datatracker.ietf.org/doc/rfc9989/) | SPF or DKIM passed **and** aligned with the visible From domain; published policy can inform receiver handling on failure | That the sender is trustworthy |
| MTA-STS | [RFC 8461](https://datatracker.ietf.org/doc/html/rfc8461) | Inbound mail to you must use verified TLS | Anything about the sender's identity |
| TLS-RPT | [RFC 8460](https://datatracker.ietf.org/doc/html/rfc8460) | Senders report TLS delivery failures to you | — |

<a id="audit-a-domain-read-only"></a>
## 📜 Audit A Domain (Read-Only)

Replace `example.com` with the domain under review. These commands only query public DNS.

```bash
# SPF: should be exactly one TXT record starting with v=spf1
dig +short TXT example.com | grep -i "v=spf1"

# DMARC policy
dig +short TXT _dmarc.example.com

# DKIM: the selector depends on the mail provider
dig +short TXT selector1._domainkey.example.com   # Microsoft 365 (also selector2)
dig +short TXT google._domainkey.example.com      # Google Workspace default

# MTA-STS and TLS reporting
dig +short TXT _mta-sts.example.com
dig +short TXT _smtp._tls.example.com
curl -s https://mta-sts.example.com/.well-known/mta-sts.txt
```

```powershell
# Windows equivalents
Resolve-DnsName -Type TXT example.com | Where-Object Strings -match 'v=spf1'
Resolve-DnsName -Type TXT _dmarc.example.com
```

### What To Look For

| Finding | Why It Is A Problem | Fix |
|---|---|---|
| Two SPF records | Receivers treat it as a permanent error, so SPF fails | Merge into one record |
| SPF needs more than 10 DNS lookups | RFC 7208 limit; SPF returns `permerror` | Remove unused `include:` entries; do not "flatten" by hand unless you maintain it |
| `+all` or `?all` | Authorizes or ignores everyone | End with `~all` or `-all` once all senders are listed |
| No DMARC record | Receivers have no policy and you get no reports | Publish `p=none` with a `rua=` address to start |
| `p=none` for months with no one reading reports | Monitoring without action | Review reports, fix senders, move to `quarantine` then `reject` |
| DKIM key under 1024 bits | Weak; some receivers ignore it | Rotate to 2048-bit keys |
| Parked or non-mail domain has no records | Easy to spoof | Publish `v=spf1 -all` and `v=DMARC1; p=reject;` |

<a id="rollout-without-breaking-mail"></a>
## 📧 Rollout Without Breaking Mail

| Step | Action | Exit Criterion |
|---|---|---|
| 1 | List every system that sends as your domain: mail host, CRM, invoicing, help desk, marketing, copiers, website forms | Owner named for each |
| 2 | Publish SPF and enable DKIM signing on each sender | Each sender passes in a test message's headers |
| 3 | Publish `v=DMARC1; p=none; rua=mailto:dmarc@example.com` | Reports arriving daily |
| 4 | Read 2–4 weeks of aggregate reports (a parser or hosted DMARC service helps) | Every legitimate source aligned |
| 5 | Move to `p=quarantine`, optionally with `t=y` first (see below) | No legitimate mail quarantined for 2 weeks |
| 6 | Move to `p=reject`; add `sp=reject` and `np=reject` for subdomains | Policy holds; reports reviewed monthly |

Example final record:

```text
v=DMARC1; p=reject; sp=reject; np=reject; adkim=s; aspf=s; rua=mailto:dmarc@example.com
```

Strict alignment (`adkim=s; aspf=s`) is optional. Use relaxed (the default) if subdomains or third parties send on your behalf.

<a id="what-changed-in-2026"></a>
## 🆕 What Changed In 2026

RFC 9989 (published May 19–20, 2026) moved DMARC to the IETF Standards Track ([datatracker](https://datatracker.ietf.org/doc/rfc9989/), [dmarc.org announcement](https://dmarc.org/2026/05/ietf-publishes-updated-dmarc-specification/)).

| Change | Practical Effect |
|---|---|
| `pct=` removed | Percentage rollout is gone. Use `t=y` ("testing"), which asks receivers to apply one step less strict than your published policy |
| `rf=` and `ri=` removed | Unused report-format and interval tags; reports are daily |
| `np=` added | Separate policy for **non-existent** subdomains, a common spoofing target |
| `psd=` added | For public-suffix operators; ordinary domains leave it out |
| DNS tree walk replaces the Public Suffix List | Organizational-domain discovery changes; results can differ between old and new receivers during the transition |
| SPF for DMARC uses only MAIL FROM | No fallback to the HELO identity |

Receivers that still implement RFC 7489 ignore `t=` and `np=`, so do not rely on them alone during 2026–2027.

<a id="mailbox-provider-requirements"></a>
## 🗺️ Mailbox-Provider Requirements

Google and Yahoo began enforcing sender requirements in February 2024; Microsoft began enforcing for Outlook.com, Hotmail.com and Live.com on May 5, 2025 ([AWS summary](https://aws.amazon.com/blogs/messaging-and-targeting/navigate-bulk-sender-requirements-with-amazon-ses)). For senders of more than about 5,000 messages a day to those consumer domains:

- SPF **and** DKIM, plus a DMARC record (at least `p=none`) with alignment
- One-click unsubscribe ([RFC 8058](https://datatracker.ietf.org/doc/html/rfc8058)) for marketing mail at Google and Yahoo, honored within two days; Microsoft requires a working unsubscribe link
- Spam-complaint rates kept low (Google and Yahoo cite under 0.3%)
- Valid reverse DNS and TLS

Thresholds and wording change; check each provider's current sender guidelines before a deliverability audit.

<a id="controls-authentication-cannot-replace"></a>
## ⚠️ Controls Authentication Cannot Replace

| Risk | Control |
|---|---|
| Real mailbox taken over | Phishing-resistant MFA ([guide](../Cloud/Identity/phishing-resistant-authentication.md)); alert on new inbox rules and logins from new locations |
| Attacker hides replies with inbox rules | Review forwarding and rules (below) |
| Look-alike domain (`examp1e.com`) | Register obvious variants; tag external mail; train staff to check sender domains |
| "Please update our bank details" | Verify every payment change by calling a number already on file, never one in the email; require two approvers |
| Urgent request from an executive | Written policy that no wire is sent on email alone; a code word or callback for exceptions |

```powershell
# Exchange Online (ExchangeOnlineManagement module, read-only)
Connect-ExchangeOnline
Get-Mailbox -ResultSize Unlimited |
  Where-Object { $_.ForwardingSmtpAddress -or $_.ForwardingAddress } |
  Select-Object PrimarySmtpAddress, ForwardingSmtpAddress, ForwardingAddress
Get-InboxRule -Mailbox user@example.com |
  Select-Object Name, Enabled, ForwardTo, RedirectTo, DeleteMessage, MoveToFolder
```

<a id="validation"></a>
## ✅ Validation

| Test | Pass Criterion |
|---|---|
| Send from each approved system to a Gmail or Outlook.com test inbox and view the original headers | `spf=pass`, `dkim=pass`, `dmarc=pass` with your domain |
| In a lab, send to your own test inbox from an unapproved server with your domain in From and neither aligned SPF nor aligned DKIM passing | DMARC fails; record observed disposition (rejection or quarantine when expected by receiver policy) |
| Aggregate reports | Reviewed monthly; unknown sources investigated |
| Payment-change drill (tabletop) | Staff follow the callback procedure |

<a id="sources"></a>
## 📚 References

- [RFC 9989: DMARC](https://datatracker.ietf.org/doc/rfc9989/) · [dmarc.org on the 2026 update](https://dmarc.org/2026/05/ietf-publishes-updated-dmarc-specification/) · [Mimecast summary of removed tags](https://www.mimecast.com/blog/dmarc-is-now-an-official-internet-standard/)
- [RFC 7208 (SPF)](https://datatracker.ietf.org/doc/html/rfc7208) · [RFC 6376 (DKIM)](https://datatracker.ietf.org/doc/html/rfc6376) · [RFC 8461 (MTA-STS)](https://datatracker.ietf.org/doc/html/rfc8461) · [RFC 8058 (one-click unsubscribe)](https://datatracker.ietf.org/doc/html/rfc8058)
- [AWS: bulk sender requirements](https://aws.amazon.com/blogs/messaging-and-targeting/navigate-bulk-sender-requirements-with-amazon-ses)
- [CyberScoop on the FBI IC3 2025 report](https://cyberscoop.com/fbi-internet-crime-complaint-center-annual-cybercrime-report/)

<a id="related-guides"></a>
## 📎 See Also

- [Phishing Analysis SOP](../PlayBooks/sop_phishing_analysis.md)
- [DNS Hijacking & Secure DNS](../Documentation/dns-hijacking-secure-dns.md)
- [M365 SCuBA Assessment](../Cloud/m365-scuba-assessment.md)
- [Cloud Identity](../Cloud/Identity/README.md)
- [Microsoft Exchange checklist](../Checklists/microsoft-exchange.md), historical on-premises Exchange attack paths for defensive review
- [Zphisher: Phishing Framework Analysis, Detection & Safe Awareness Labs](../Tradecraft/zphisher-threat-analysis.md)
- [Deepfake & Voice-Clone Defense](./deepfake-and-voice-clone-defense.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
