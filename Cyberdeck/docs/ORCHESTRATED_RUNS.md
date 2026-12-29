# 🤖 One-Click Orchestrated Runs & Result-Driven Pivots

> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized security
> testing, education, and defensive research. Testing outside your authorization
> may violate applicable law, contracts, or policy; legal requirements depend on
> jurisdiction and circumstances. Obtain written authorization and stay within
> scope. See [LEGAL.md](../../LEGAL.md).

> [!NOTE]
> Design reference for milestone **M4 (supervised tool execution)** in the [roadmap](IMPLEMENTATION_ROADMAP.md). It describes behavior, not shipped code. "One click" means one click *after* every authorization gate is satisfied; it never replaces those gates.

[Cyberdeck Home](../README.md) · [Assessment Workflow](ASSESSMENT_WORKFLOW.md) · [Threat-Intel Integration](THREAT_INTEL_INTEGRATION.md) · [Updates & Operations](UPDATES_AND_OPERATIONS.md) · [Implementation Roadmap](IMPLEMENTATION_ROADMAP.md)

## 🎯 Purpose

Describe how one approved, previewed run can chain assessment steps and suggest follow-ups from the results.

<a id="goal"></a>
## 🏆 Goal

Make a routine, already-approved engagement sequence push-button without making it fragile or unsafe:

1. Preview exactly what will run and against what.
2. Run it in one action.
3. Pivot automatically on what the results show, but only in ways that need no new authority.
4. Never let one missing tool, key or provider sink the whole run.

<a id="preview-then-bind-the-run-to-the-preview"></a>
## 🖼️ Preview, Then Bind The Run To The Preview

| Element | Reference behavior |
| --- | --- |
| Targets | Expand the signed scope to literal host addresses, remove exclusions, enforce a hard host cap (for example 64) and refuse oversized ranges instead of truncating them silently |
| Gates | Split **required** gates (signed authorization verified, method approved, window open, not stopped) from **capability** checks (scanner installed, keys present) |
| Plan digest | Hash the ordered step list and options (SHA-256). Starting the run requires echoing that digest, so scope or option changes after the preview force a new preview |
| Confirmation | An explicit operator acknowledgement that the targets and gates were reviewed |
| Lock | One active run per engagement; a stale lock is reported, not silently cleared |

<a id="reference-step-sequence"></a>
## 📚 Reference Step Sequence

| Step | Action | Touches the client? |
| --- | --- | --- |
| Scan | The engagement's approved, bounded scan profile, one literal target at a time; **every target re-checks** authorization, scope, window and stop | Yes, within the signed method |
| Intel | Third-party reputation lookups of in-scope **public** addresses and listed domains; lookups only, no submissions, no personal-data providers | No |
| Pivot | Derive follow-ups from results (below) | No (automatic part) |
| Correlate | Offline review-candidate queue from observations | No |
| Report | Draft report including third-party context and suggested next tests, clearly labeled unconfirmed | No |

<a id="resilience-record--continue"></a>
## 🗄️ Resilience: Record & Continue

| Situation | Step state | Run continues? |
| --- | --- | --- |
| Tool not installed on this host | `unavailable` | Yes; later steps still run |
| No API key, provider down or rate-limited | `unavailable` | Yes |
| A step raises an error | `failed` with the reason | Yes |
| Authorization changes mid-run (for example the window closes) | Remaining **active** steps `blocked` | Passive steps, correlation and report still complete |
| Emergency stop | Remaining steps `skipped` | **No**: stop halts everything and the active process is terminated |

Final states: `completed`, `completed_with_gaps` (report lists what did not run), `stopped`, `interrupted`. A zero exit code is not a finding, and a gap must be reported as a coverage limitation rather than silently dropped.

<a id="result-driven-pivots"></a>
## 📊 Result-Driven Pivots

Pivots split into two classes:

- **Automatic** follow-ups only query third parties about what was observed: reputation of each public host that has open services, and possible CVEs for each identified product plus version (for example an NVD keyword search). They add context without new authority.
- **Approval-required** follow-ups actively test the client beyond the signed method. They are **listed, not run**. Each comes with the reason, the exact method wording to add to a signed scope amendment and the procedure to follow. If the engagement already authorizes a matching read-only collector, the suggestion points to it instead.

Example rule table (extend it for your own procedures):

| Observed open port(s) | Suggested follow-up | Method wording to authorize |
| --- | --- | --- |
| 21 | FTP exposure review | Anonymous-login and AUTH TLS check against the listed host |
| 22 | SSH configuration review | Non-authenticated SSH algorithm enumeration against the listed host |
| 23 | Telnet exposure | Telnet banner capture against the listed host |
| 25, 465, 587 | Mail relay & STARTTLS review | Non-delivering open-relay and STARTTLS check |
| 80, 8080, 8000, 8888 | HTTP management interface review | Title/header capture only (no crawling or web-app testing) |
| 443, 8443, 4443 | TLS certificate & protocol review | Certificate and protocol-version enumeration |
| 139, 445 | SMB signing / SMBv1 check | Non-authenticated SMB protocol and signing enumeration |
| 161 | SNMP community exposure | Rate-limited SNMP v1/v2c read-only check with an agreed community list |
| 3389 | RDP exposure / NLA check | Non-authenticated RDP security-layer enumeration |
| 5900, 5901 | VNC authentication check | Security-type enumeration, no password guessing |
| 1433, 3306, 5432, 1521, 27017, 6379, 9200 | Database service exposure | Banner / unauthenticated-access check without credentials |
| 111, 2049 | NFS export review | Export listing against the listed host |
| 515, 631, 9100 | Printer management exposure | Service identification, no print jobs |
| 8291, 8728, 8729 | Router management exposure | Read-only scoped device collection with a restricted account |

Keep the rule table in code, version it and review changes. A rule must never upgrade itself from "suggested" to "run".

<a id="acceptance-checks"></a>
## ✅ Acceptance Checks

| Check | Pass condition |
| --- | --- |
| Digest binding | Changing scope, domains or options after preview makes start refuse |
| Missing scanner | Run finishes `completed_with_gaps` with scans `unavailable` and a report built |
| Single failure | One crashing target or provider does not stop later steps |
| Mid-run gate change | Further scans blocked, passive steps finish, reason recorded |
| Emergency stop | Active process terminated and every remaining step skipped |
| Pivot boundary | Approval-required follow-ups appear only as suggestions; nothing active runs beyond the signed method |

## 📎 See Also

- [Staged Cyberdeck Assessment Workflow](ASSESSMENT_WORKFLOW.md)
- [Threat-Intel API Integration Pattern](THREAT_INTEL_INTEGRATION.md)
- [Updates, Launchers & Headless Operation](UPDATES_AND_OPERATIONS.md)
- [Public Reference To Private Implementation](IMPLEMENTATION_ROADMAP.md)
- [Acceptance & Qualification Matrix](ACCEPTANCE_TESTS.md)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
