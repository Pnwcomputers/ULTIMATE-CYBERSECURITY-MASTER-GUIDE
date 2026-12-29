# 🛡️ Small-Business Security Program

*Part of [Hardening & Defensive Baselines](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

> [!NOTE]
> This page summarizes public guidance and laws for planning purposes. It is not legal advice. Breach-notification and sector rules depend on the data, the people affected and where they live; confirm obligations with counsel.

<a id="purpose"></a>
## 🎯 Purpose

Pull the rest of this section into one program a business with 1–50 staff can run, using the NIST CSF 2.0 Small Business Quick-Start Guide ([NIST SP 1300](https://csrc.nist.gov/pubs/sp/1300/final)) as the frame.

<a id="the-program-on-one-page"></a>
## 💻 The Program On One Page

| CSF 2.0 Function | What A Small Business Does | Guide |
|---|---|---|
| **Govern** | Name an owner; write a short policy; list vendors; decide on cyber insurance | [Vendor Risk](./vendor-and-third-party-risk.md) |
| **Identify** | Inventory devices, accounts, data and where sensitive data lives | [Patch Management §1](./vulnerability-and-patch-management.md#1-know-what-you-have) |
| **Protect** | MFA everywhere, password manager, patching, endpoint baselines, email authentication, training | [Windows](./windows-endpoint-hardening.md) · [Linux & macOS](./linux-and-macos-hardening.md) · [Email](./email-authentication-and-bec.md) · [Awareness](./security-awareness-and-phishing-simulation.md) |
| **Detect** | EDR or Defender alerts go to someone who reads them; sign-in alerts on email | [SIEM](../IncidentResponse/SIEM/README.md) |
| **Respond** | One-page incident plan with phone numbers; know your notification deadlines | [Incident Response](../IncidentResponse/README.md) |
| **Recover** | Backups that are offline or immutable, and restored as a test | [Backup Isolation & Restore Testing](../IncidentResponse/Recovery/backup-isolation-and-restore-testing.md) |

<a id="the-first-30-days"></a>
## 🚀 The First 30 Days

| Week | Actions |
|---|---|
| 1 | MFA on email, banking, payroll, remote access and admin accounts; remove ex-employee accounts |
| 2 | Password manager for all staff; turn on automatic updates; confirm Defender/EDR is running on every PC |
| 3 | Backups: 3 copies, 2 media types, 1 offline or immutable; test a restore |
| 4 | Publish SPF/DKIM/DMARC; write the payment-change callback rule; one-page incident contact list |

<a id="what-cyber-insurers-commonly-ask-for"></a>
## 💼 What Cyber Insurers Commonly Ask For

Applications vary by carrier, but 2026 questionnaires consistently focus on a core set, and increasingly want **evidence** rather than a yes/no answer ([Duo overview](https://duo.com/learn/cyber-insurance-requirements)):

| Control | Evidence To Keep |
|---|---|
| MFA on email, remote access and privileged accounts | Screenshot of enforcement policy; list of exceptions |
| EDR on all endpoints and servers | Console export showing coverage |
| Backups that are offline or immutable, and tested | Restore-test log with date and result |
| Patch cadence | Patch report or RMM dashboard |
| Written incident-response plan | The plan and the date of the last tabletop |
| Security awareness training | Completion records |
| Email filtering and payment-verification procedure | Policy document |

Answer applications accurately: a "yes" that turns out to be untrue can jeopardize a claim. If unsure how a control is implemented (for example, whether your IT provider's remote tool uses MFA), check before signing.

<a id="rules-that-often-apply-to-small-firms"></a>
## 💡 Rules That Often Apply To Small Firms

### FTC Safeguards Rule (Tax Preparers, Accountants, Lenders, Auto Dealers)

The Gramm-Leach-Bliley Act Safeguards Rule (16 CFR Part 314) treats many small businesses as "financial institutions," explicitly including professional tax preparers.

| Requirement | Summary |
|---|---|
| Written Information Security Plan (WISP) | Required; IRS [Publication 5708](https://www.irs.gov/newsroom/irs-security-summit-remind-tax-pros-they-need-a-written-information-security-plan-to-protect-client-data) provides a template for tax and accounting practices |
| Qualified Individual, risk assessment, MFA, encryption, training, vendor oversight, incident plan | Elements of the program under §314.4 |
| FTC notification | For unauthorized acquisition of unencrypted customer information involving **500 or more** consumers: notify the FTC as soon as possible and **no later than 30 days** after discovery ([FTC](https://www.ftc.gov/node/85367)) |

### State Breach-Notification Laws (Pacific Northwest Examples)

| State | Notice To Residents | Notice To Attorney General |
|---|---|---|
| Washington ([RCW 19.255.010](https://app.leg.wa.gov/RCW/default.aspx?cite=19.255.010)) | Most expedient time possible, no more than **30 days** after discovery | If more than **500** Washington residents, within 30 days ([WA AG](https://atg.wa.gov/washington-s-data-breach-notification-laws)) |
| Oregon (ORS 646A.600–.604) | No later than **45 days** after discovery | If more than **250** Oregon residents ([DWT summary](https://www.dwt.com/gcp/states/oregon)) |

Every U.S. state has its own law; a breach affecting customers in several states triggers several sets of rules. HIPAA, PCI DSS and contracts can add more. See [Compliance & GRC](../Compliance/README.md).

<a id="yearly-calendar"></a>
## 🗺️ Yearly Calendar

| Month | Activity |
|---|---|
| Quarterly | Access review (staff and vendors); restore test |
| Twice a year | Re-run endpoint audit scripts; review DMARC reports |
| Yearly | Update the WISP/policy; tabletop exercise; vendor reviews; insurance renewal evidence pack |

<a id="sources"></a>
## 📚 References

- [NIST SP 1300: CSF 2.0 Small Business Quick-Start Guide](https://csrc.nist.gov/pubs/sp/1300/final) · [NIST Small Business Cybersecurity Corner](https://www.nist.gov/itl/smallbusinesscyber)
- [FTC: Safeguards Rule notification amendment](https://www.ftc.gov/node/85367) · [IRS: WISP reminder & Publication 5708](https://www.irs.gov/newsroom/irs-security-summit-remind-tax-pros-they-need-a-written-information-security-plan-to-protect-client-data)
- [Washington AG: breach notification laws](https://atg.wa.gov/washington-s-data-breach-notification-laws) · [RCW 19.255.010](https://app.leg.wa.gov/RCW/default.aspx?cite=19.255.010) · [DWT: Oregon summary](https://www.dwt.com/gcp/states/oregon)
- [Duo: cyber insurance requirements](https://duo.com/learn/cyber-insurance-requirements)

<a id="related-guides"></a>
## 📎 See Also

- [Hardening section index](./README.md)
- [Incident Response Recovery](../IncidentResponse/Recovery/README.md)
- [Legal, insurance & regulatory decision records](../IncidentResponse/Recovery/decision-records-legal-insurance-regulatory.md)
- [Compliance Regulations](../Compliance/regulations.md)
- [CMMC (Cybersecurity Maturity Model Certification)](../Compliance/cmmc.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
