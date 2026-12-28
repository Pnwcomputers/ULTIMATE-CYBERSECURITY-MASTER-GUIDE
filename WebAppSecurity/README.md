# 🕸️ Web Application Security

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Methodology, OWASP Top 10, and tooling for authorized web application security assessment**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Focus](https://img.shields.io/badge/Focus-Web_AppSec-blue?style=for-the-badge)
![OWASP](https://img.shields.io/badge/OWASP-Top_10-orange?style=for-the-badge)
![Use](https://img.shields.io/badge/Use-Authorized_Only-red?style=for-the-badge)

</div>

---

## 🎯 Purpose

Dedicated home for web application security - the OWASP Top 10, a repeatable
assessment methodology, and the tooling (Burp Suite, API/GraphQL testing) used to
find and fix web vulnerabilities during authorized engagements.

## ⚙️ Function

Indexes the Web Application Security section: an OWASP Top 10 deep-dive (2025
final edition, mapped to the superseded 2021 edition) and a full web application penetration testing
methodology covering reconnaissance, mapping, the Burp Suite workflow, injection
and access-control testing, business-logic flaws, and API/GraphQL testing - each
paired with defensive guidance. Eight canonical API security guides cover threat
modeling, authorization, OAuth 2.0/OIDC, session and token lifecycle, rate limits,
file and parser boundaries, error handling, and webhooks, GraphQL and gRPC; the
[secure API lab](./labs/secure-api/README.md) shows each control against a
vulnerable counterpart on loopback only.

## 🏆 Goal

Give practitioners a single canonical web-AppSec reference: understand each risk
class, test for it methodically, and remediate it - rather than the web content
being scattered across the master guides.

## 📋 When To Use

- Scoping or executing an authorized web application penetration test
- Looking up a specific OWASP Top 10 category (how it works, how to test, how to fix)
- Building a repeatable methodology / Burp workflow for web assessments
- Reviewing a web app or API defensively against the current OWASP risks

## 📑 Table Of Contents

- [Overview](#-overview)
- [Folder Contents](#-folder-contents)
- [Testing Approach](#-testing-approach)
- [Labs](#-labs)
- [Security & Legal Disclaimer](#️-security--legal-disclaimer)
- [Resources](#-resources)
- [See Also](#-see-also)

## 🧭 Overview

Web applications are the most exposed part of most organizations' attack surface,
and web AppSec is one of the most frequently referenced topics across this
repository - but it previously had no dedicated home. This section consolidates
it: what the current risks are, how to test for them, and how to defend.

The material is **dual-use** - every risk class pairs the offensive perspective
(how it is found and exploited) with the defensive one (how to prevent and detect
it), mirroring the [Tradecraft](../Tradecraft/) convention.

## 📂 Folder Contents

| File | Description | Status |
|------|-------------|--------|
| **[owasp-top-10.md](./owasp-top-10.md)** | OWASP Top 10:2025 final-edition deep-dive - each category with exploitation, testing, and defense, plus a 2021→2025 mapping | ✅ Complete |
| **[methodology.md](./methodology.md)** | Web app pentest methodology: recon, mapping, Burp Suite workflow, injection/access-control/business-logic testing, API & GraphQL testing, reporting | ✅ Complete |
| **[owasp-cheat-sheet-series.md](./owasp-cheat-sheet-series.md)** | All 143 OWASP index entries (139 current cheat sheets by topic, 4 retired with replacements), a Top 10:2025 map, a finding → fix lookup for reports, and an offline/homelab mirror | ✅ Reference |
| **[owasp-assessment-and-nuclei.md](./owasp-assessment-and-nuclei.md)** | Versioned ASVS requirements, WSTG test methods, reviewed Nuclei templates, evidence and retesting workflow | ✅ Reference |
| **[sqlmap-guide.md](./sqlmap-guide.md)** | SQLi detection in synthetic labs, false positives, remediation & evidence | Guide |
| **[api-threat-modeling.md](./api-threat-modeling.md)** | API threat modeling: assets, trust boundaries and abuse cases mapped to the OWASP API Security Top 10 2023 | Guide |
| **[api-authorization.md](./api-authorization.md)** | Object, function and property-level authorization (API1, API5, API3:2023), mass assignment and excessive data exposure | Guide |
| **[oauth-oidc-implementation.md](./oauth-oidc-implementation.md)** | OAuth 2.0 and OpenID Connect clients and servers: RFC 9700, PKCE (RFC 7636), redirect URI matching, ID token and JWT validation, sender-constrained tokens | Guide |
| **[session-and-token-lifecycle.md](./session-and-token-lifecycle.md)** | Session cookies, rotation, timeouts, logout, refresh-token rotation, revocation and introspection | Guide |
| **[rate-limiting-and-resource-exhaustion.md](./rate-limiting-and-resource-exhaustion.md)** | Server-side rate limits, `429`/`Retry-After`, pagination, payload and execution limits (API4, API6:2023) | Guide |
| **[file-upload-and-parser-boundaries.md](./file-upload-and-parser-boundaries.md)** | File uploads, archive extraction (zip slip, decompression bombs), XML/XXE parser hardening and content sniffing | Guide |
| **[secure-error-handling.md](./secure-error-handling.md)** | Generic error responses, RFC 9457 Problem Details, server-side logging and failing closed | Guide |
| **[webhooks-graphql-and-grpc.md](./webhooks-graphql-and-grpc.md)** | Inbound webhook signatures, timestamps and replay protection; GraphQL depth, alias and introspection limits; gRPC authentication and reflection | Guide |
| **[labs/secure-api/](./labs/secure-api/README.md)** | Loopback-only CI lab: an intentionally vulnerable and a fixed API for BOLA/BFLA/BOPLA, OAuth/OIDC, sessions, limits, uploads and parsers, webhooks, GraphQL and fail-closed errors | Lab |

## 🧭 Testing Approach

![Authorized web application testing lifecycle](../assets/diagrams/webapp-assessment-cycle.svg)

*Use written rules of engagement and validate scanner findings.*

A web assessment generally proceeds in phases (detailed in
[methodology.md](./methodology.md)):

1. **Recon & mapping** - enumerate content, endpoints, technologies, and roles.
2. **Configuration & deployment** - TLS, headers, exposed files, default creds.
3. **Authentication & session** - login flaws, session handling, MFA, JWT
   (see [OAuth 2.0 & OIDC implementation](./oauth-oidc-implementation.md) and [Session & token lifecycle](./session-and-token-lifecycle.md)).
4. **Authorization** - horizontal/vertical access control (the #1 risk class).
5. **Input handling** - injection (SQLi, command, template), XSS, deserialization.
6. **Business logic** - abuse of legitimate functionality and workflows.
7. **APIs** - REST, GraphQL and gRPC testing, plus webhooks (see
   [API authorization](./api-authorization.md), [Rate limiting & resource exhaustion](./rate-limiting-and-resource-exhaustion.md) and [Webhooks, GraphQL & gRPC](./webhooks-graphql-and-grpc.md)).
8. **Reporting** - reproducible findings mapped to OWASP / CWE with remediation
   (the [cheat sheet finding → fix lookup](./owasp-cheat-sheet-series.md#finding--fix-quick-lookup) gives the remediation reference).

## 🧪 Labs

- **[Secure API lab](./labs/secure-api/README.md)** - an intentionally vulnerable and a fixed
  implementation of the same small API, attacked by local checks on `127.0.0.1` inside an
  `unshare -rn` network namespace. All 67 cases passed in
  [CI run 46241150192](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46241150192)
  ([evidence manifest](./labs/secure-api/evidence/ci-run-46241150192.json)). The code is synthetic
  and illustrative; it is not an assessment of any real application, framework or library.

## ⚠️ Security & Legal Disclaimer

> [!CAUTION]
> **Authorized use only.** The techniques here are for authorized penetration
> testing, education, and defensive research. Testing without authorization may
> violate applicable laws, contracts, or policies; the legal analysis depends on
> jurisdiction and facts. Obtain written permission, follow the signed scope and
> rules of engagement, and see [LEGAL.md](../LEGAL.md).

## 📚 Resources

- [OWASP Top 10:2025](https://top10.owasp.org/) - current awareness document for broad risk prioritization; it is not a comprehensive test plan or compliance standard.
- [OWASP Web Security Testing Guide (WSTG) v4.2](https://wstg.owasp.org/v4.2/) - versioned practical test scenarios; adapt them to scope and threat model, and do not treat the guide as a rigid checklist or compliance standard.
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/) - verifiable security requirements
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) - concise defensive guidance per topic; see the [integrated reference](./owasp-cheat-sheet-series.md) for the full catalog and finding → fix map
- [PortSwigger Web Security Academy](https://portswigger.net/web-security) - free, hands-on labs
- [MITRE CWE](https://cwe.mitre.org/) - weakness taxonomy referenced by findings

<a id="related-files"></a>
## 📎 See Also

- [owasp-top-10.md](owasp-top-10.md) - OWASP Top 10:2025 deep-dive with testing and defense
- [methodology.md](methodology.md) - Web application penetration testing methodology
- [owasp-cheat-sheet-series.md](owasp-cheat-sheet-series.md) - OWASP Cheat Sheet Series catalog, Top 10:2025 map and finding → fix lookup
- [owasp-assessment-and-nuclei.md](owasp-assessment-and-nuclei.md) - ASVS/WSTG mapping and safe Nuclei review
- [sqlmap-guide.md](sqlmap-guide.md) - SQLi detection in synthetic labs
- [api-threat-modeling.md](api-threat-modeling.md) - API threat modeling
- [api-authorization.md](api-authorization.md) - API authorization
- [oauth-oidc-implementation.md](oauth-oidc-implementation.md) - OAuth 2.0 & OIDC implementation
- [session-and-token-lifecycle.md](session-and-token-lifecycle.md) - Session & token lifecycle
- [rate-limiting-and-resource-exhaustion.md](rate-limiting-and-resource-exhaustion.md) - Rate limiting & resource exhaustion
- [file-upload-and-parser-boundaries.md](file-upload-and-parser-boundaries.md) - File upload & parser boundaries
- [secure-error-handling.md](secure-error-handling.md) - Secure error handling
- [webhooks-graphql-and-grpc.md](webhooks-graphql-and-grpc.md) - Webhooks, GraphQL & gRPC
- [labs/secure-api/README.md](labs/secure-api/README.md) - Vulnerable vs fixed API lab with CI evidence
- [../GLOSSARY.md](../GLOSSARY.md) - Acronyms and terms (OWASP, CWE, SSRF, XSS…)
- [../LEGAL.md](../LEGAL.md) - Legal notice and authorized-use terms
- **Historical browser and session context:** [Stealing the Network study companion](../CaseStudies/Stealing-the-Network/README.md) connects browser trust, cookies and independent server-side authorization to contemporary controls.
- **Historical client-side exposure:** [Operation Aurora](../CaseStudies/operation-aurora-2009-2010.md) discusses browser vulnerabilities and defensive remediation. It is not a server-side web application intrusion tutorial.
- **Development resources:** [Debugging, Testing & Secure Delivery](../Programming/testing-and-delivery.md) · [Programming Techniques & Code Lifecycle](../Programming/development-techniques.md) · [CLI & Reproducible Development Environments](../Programming/development-environment.md).
- **Payment-page scope & third-party checkout:** [PCI DSS 4.0.1 Scoping & Segmentation](../Compliance/pci-dss-scoping.md#merchant-checkout--saq-eligibility--avoid-common-shortcuts) distinguishes hosted redirects, processor iframes, merchant-managed scripts, required ASV scanning where applicable, and PCI compliance-assessment boundaries.
- **Related application security references:** [OWASP Cheat Sheet Series - integrated reference](./owasp-cheat-sheet-series.md) ([upstream](https://github.com/OWASP/CheatSheetSeries)), [awesome-appsec](https://github.com/paragonie/awesome-appsec) and [the PNWC source map](../Documentation/awesome-hacking-collections-integration.md).
- **Byte-level foundations:** [Hexadecimal & Binary Data Analysis](../Algorithms/hexadecimal-and-binary-analysis.md) · [ASCII, Unicode & Character Encoding](../Algorithms/ascii-and-character-encoding.md) · [Hex & ASCII Field Reference & Offline Labs](../Algorithms/hex-ascii-field-reference.md).
- **Historical testing examples:** [Cypherpunk toolkit curation](../Documentation/cypherpunk-pentesting-toolkit-review.md) links archived SQLi, browser, and HTTP exercises for context; use current OWASP testing standards for assessments.
- **Owned API labs:** [Developer documentation index](../Documentation/curated-technical-docs.md) links to [FastAPI](https://fastapi.tiangolo.com/) and [Django](https://docs.djangoproject.com/) docs. Pair framework-specific implementation details with [OWASP API Security](https://owasp.org/API-Security/).
- **API inventory and safe testing references:** [Curated Security API Catalog](../Documentation/security-public-api-catalog.md) includes APIs.guru, Postman Echo, GitGuardian and disclosure-management services. Use synthetic data and written scope; public OpenAPI specifications do not confer testing authorization.
- **Assessment standards and approved automation:** [OWASP ASVS/WSTG mapping and Nuclei template review](owasp-assessment-and-nuclei.md) adds versioned verification requirements, test evidence and safe scanner selection; follow the [client findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md) for remediation and retesting.

<a id="-related-sections"></a>
### Related Sections

- [`/Tradecraft`](../Tradecraft/) - Offensive/defensive deep-dives (AD, C2, evasion) that pair with web AppSec
- [`/Checklists`](../Checklists/) - Quick-reference assessment checklists
- [`/OSINT`](../OSINT/) - Reconnaissance that precedes a web assessment
- [`/Scripts`](../Scripts/) - Automation and payload references
- [`ultimate_cybersecurity_master_guide.md`](../ultimate_cybersecurity_master_guide.md) - Web Application Reconnaissance / Vulnerabilities (summary sections)
- [`advanced_techniques_part2.md`](../advanced_techniques_part2.md#web-application-security) - Defensive web application patterns (template/command execution, XML, database and API inputs)

---

<div align="center">

**⚠️ USE THIS REPO RESPONSIBLY AND LEGALLY ⚠️**

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

</div>

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
