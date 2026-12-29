# 📑 OWASP Cheat Sheet Series - Integrated Reference

_Last reviewed: 2026-12-07. All 143 index entries were checked against the live sitemap, and each one-line note was compared with the cheat sheet's own source text at [OWASP/CheatSheetSeries@83c625b](https://github.com/OWASP/CheatSheetSeries/tree/83c625b) (2026-12-05). The index pages, the offline bundle layout (from upstream's build workflow), the build steps and the license were checked against the same sources._

**⚡ Jump to:** [Top 10:2025 → Cheat Sheet Map](#️-top-102025--cheat-sheet-map) · [Finding → Fix Quick Lookup](#-finding--fix-quick-lookup)

> [!NOTE]
> **Defensive reference.** The OWASP Cheat Sheet Series is primarily remediation and
> secure-design guidance. A small number of entries (for example XSS Filter Evasion)
> describe attack techniques; use those only in authorized testing. See [LEGAL.md](../LEGAL.md).

**Prerequisites:** [OWASP Top 10 deep-dive](./owasp-top-10.md) and the [web application testing methodology](./methodology.md).

## 🎯 Purpose

Bring the [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) into this guide
as a first-class reference: every cheat sheet, grouped by topic, mapped to the
OWASP Top 10:2025 and to the matching guides already in this repository.

## 📋 When To Use

- Writing the remediation section of a web, API or cloud finding
- Reviewing a design, pull request or framework configuration against current OWASP advice
- Building developer training or a secure-coding checklist for a client
- Working air-gapped or on-site without reliable internet (use the offline mirror)

## 📑 Table Of Contents

- [About The Project](#-about-the-project)
- [Official Index Pages](#️-official-index-pages)
- [Top 10:2025 → Cheat Sheet Map](#️-top-102025--cheat-sheet-map)
- [Finding → Fix Quick Lookup](#-finding--fix-quick-lookup)
- [Complete Catalog By Topic](#️-complete-catalog-by-topic)
- [Offline & Homelab Mirror](#-offline--homelab-mirror)
- [Keeping Current](#-keeping-current)
- [Licensing & Reuse](#️-licensing--reuse)
- [Function](#️-function)
- [Goal](#-goal)
- [See Also](#-see-also)

<a id="about-the-project"></a>
## 🌐 About The Project

The OWASP Cheat Sheet Series is a collection of short, topic-focused application security
guides maintained by the OWASP community on [GitHub](https://github.com/OWASP/CheatSheetSeries)
and published at [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/). It complements
the other OWASP documents this guide already uses:

| OWASP Document | Answers | Where It Lives Here |
| --- | --- | --- |
| [Top 10:2025](https://top10.owasp.org/) | Which risk classes matter most? | [owasp-top-10.md](./owasp-top-10.md) |
| [WSTG](https://owasp.org/www-project-web-security-testing-guide/) | How do I test for it? | [owasp-assessment-and-nuclei.md](./owasp-assessment-and-nuclei.md) |
| [ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) | What must be verifiably true? | [owasp-assessment-and-nuclei.md](./owasp-assessment-and-nuclei.md) |
| **Cheat Sheet Series** | **How do I build or fix it correctly?** | **This page** |

> [!TIP]
> A practical rhythm for engagements: **Top 10** to prioritize → **WSTG** to test →
> **Cheat Sheet** for the remediation text → **ASVS** requirement ID to define "fixed".

<a id="official-index-pages"></a>
## 🗂️ Official Index Pages

The site publishes several cross-reference indexes in addition to the cheat sheets themselves.

| Index | Use It For |
| --- | --- |
| [Alphabetical index](https://cheatsheetseries.owasp.org/Glossary.html) | Finding any cheat sheet by name |
| [Top Ten index](https://cheatsheetseries.owasp.org/IndexTopTen.html) | OWASP's own map, still keyed to the **2021** Top 10 |
| [ASVS index](https://cheatsheetseries.owasp.org/IndexASVS.html) | Cheat sheets per ASVS 5.0 chapter (V1–V17) |
| [MASVS index](https://cheatsheetseries.owasp.org/IndexMASVS.html) | Cheat sheets per MASVS 2.1.0 mobile category |
| [Proactive Controls index](https://cheatsheetseries.owasp.org/IndexProactiveControls.html) | Cheat sheets per Proactive Controls (2018 edition) |

<a id="top-102025--cheat-sheet-map"></a>
## ⌨️ Top 10:2025 → Cheat Sheet Map

This repository uses the **Top 10:2025** numbering, so the table below is a PNWC mapping
built from the cheat sheet catalog. For OWASP's official 2021-keyed list use the
[Top Ten index](https://cheatsheetseries.owasp.org/IndexTopTen.html); the
[2021 → 2025 mapping](./owasp-top-10.md#2021-to-2025-mapping) explains the renumbering.

| 2025 Category | Start With | Also Useful |
| --- | --- | --- |
| [A01 Broken Access Control](./owasp-top-10.md#a01-broken-access-control) | [Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) | [IDOR](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) · [CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) · [SSRF](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) · [Mass Assignment](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html) · [Multi-Tenant](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html) |
| [A02 Security Misconfiguration](./owasp-top-10.md#a02-security-misconfiguration) | [HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) | [CSP](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) · [CORS](https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html) · [XXE](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html) · [IaC](https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html) · [Docker](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html) · [Kubernetes](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html) |
| [A03 Software Supply Chain Failures](./owasp-top-10.md#a03-software-supply-chain-failures) | [Software Supply Chain Security](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html) | [Vulnerable Dependencies](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html) · [SBOM](https://cheatsheetseries.owasp.org/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html) · [CI/CD](https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html) · [GitHub Actions](https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html) · [npm](https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html) |
| [A04 Cryptographic Failures](./owasp-top-10.md#a04-cryptographic-failures) | [Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html) | [TLS](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) · [HSTS](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html) · [Key Management](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html) · [Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) · [Post-Quantum](https://cheatsheetseries.owasp.org/cheatsheets/Post_Quantum_Cryptography_Cheat_Sheet.html) |
| [A05 Injection](./owasp-top-10.md#a05-injection) | [Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html) | [SQLi](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) · [XSS](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) · [OS Command](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html) · [SSTI](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html) · [LLM Prompt Injection](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) |
| [A06 Insecure Design](./owasp-top-10.md#a06-insecure-design) | [Threat Modeling](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) | [Abuse Case](https://cheatsheetseries.owasp.org/cheatsheets/Abuse_Case_Cheat_Sheet.html) · [Attack Surface](https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html) · [Secure Product Design](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html) · [Business Logic](https://cheatsheetseries.owasp.org/cheatsheets/Business_Logic_Security_Cheat_Sheet.html) |
| [A07 Authentication Failures](./owasp-top-10.md#a07-authentication-failures) | [Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) | [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) · [Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) · [MFA](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html) · [Credential Stuffing](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html) · [JWT](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html) |
| [A08 Software or Data Integrity Failures](./owasp-top-10.md#a08-software-or-data-integrity-failures) | [Deserialization](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html) | [Third-Party JavaScript](https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html) · [Webhook Security](https://cheatsheetseries.owasp.org/cheatsheets/Webhook_Security_Cheat_Sheet.html) · [CI/CD](https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html) |
| [A09 Security Logging & Alerting Failures](./owasp-top-10.md#a09-security-logging-and-alerting-failures) | [Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) | [Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html) |
| [A10 Mishandling of Exceptional Conditions](./owasp-top-10.md#a10-mishandling-of-exceptional-conditions) | [Error Handling](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html) | [Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html) · [Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) |

<a id="finding--fix-quick-lookup"></a>
## 🩹 Finding → Fix Quick Lookup

Use this when drafting the **Remediation** and **References** fields of a finding in the
[findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md) or the [report templates](../Templates/README.md).
Cite the cheat sheet alongside the CWE and, where the client uses it, the ASVS requirement.

| Finding | Primary Cheat Sheet | PNWC Guide |
| --- | --- | --- |
| SQL injection | [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) | [sqlmap guide](./sqlmap-guide.md) |
| Reflected / stored XSS | [XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) | [Methodology](./methodology.md) |
| DOM XSS | [DOM-Based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html) | [Methodology](./methodology.md) |
| IDOR / BOLA | [IDOR Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) | [API authorization](./api-authorization.md) |
| Missing function-level authorization | [Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) | [API authorization](./api-authorization.md) |
| Mass assignment | [Mass Assignment](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html) | [API authorization](./api-authorization.md) |
| CSRF | [CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) | [Session & token lifecycle](./session-and-token-lifecycle.md) |
| Weak session handling / missing cookie flags | [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) | [Session & token lifecycle](./session-and-token-lifecycle.md) |
| JWT accepted with `none` / wrong algorithm | [JSON Web Token](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html) | [OAuth 2.0 & OIDC](./oauth-oidc-implementation.md) |
| OAuth redirect URI / PKCE issues | [OAuth 2.0](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html) | [OAuth 2.0 & OIDC](./oauth-oidc-implementation.md) |
| No login throttling / credential stuffing | [Credential Stuffing Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html) | [Rate limiting](./rate-limiting-and-resource-exhaustion.md) |
| Weak password hashing | [Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) | [Password auditing](../Documentation/wordlists-password-auditing.md) |
| Insecure password reset | [Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) | [Session & token lifecycle](./session-and-token-lifecycle.md) |
| Missing security headers / CSP | [HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) · [CSP](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) | [A02](./owasp-top-10.md#a02-security-misconfiguration) |
| Over-permissive CORS | [CORS Security](https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html) | [A02](./owasp-top-10.md#a02-security-misconfiguration) |
| Clickjacking | [Clickjacking Defense](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html) | [A02](./owasp-top-10.md#a02-security-misconfiguration) |
| Weak TLS configuration | [Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) | [Applied cryptography](../Cryptography/applied-crypto.md) |
| Secrets in code, images or CI logs | [Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) | [Workload identity & secrets](../ContainerSecurity/workload-identity-and-secrets.md) |
| SSRF | [SSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) | [A01](./owasp-top-10.md#a01-broken-access-control) |
| XXE | [XXE Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html) | [File upload & parsers](./file-upload-and-parser-boundaries.md) |
| Unrestricted file upload | [File Upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html) | [File upload & parsers](./file-upload-and-parser-boundaries.md) |
| Path traversal | [Path Traversal Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html) | [File upload & parsers](./file-upload-and-parser-boundaries.md) |
| OS command injection | [OS Command Injection Defense](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html) | [Methodology](./methodology.md) |
| Server-side template injection | [SSTI Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html) | [Advanced techniques](../advanced_techniques_part2.md#web-application-security) |
| Insecure deserialization | [Deserialization](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html) | [A08](./owasp-top-10.md#a08-software-or-data-integrity-failures) |
| Open redirect | [Unvalidated Redirects & Forwards](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html) | [Methodology](./methodology.md) |
| Verbose errors / stack traces | [Error Handling](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html) | [Secure error handling](./secure-error-handling.md) |
| No rate limits / resource exhaustion | [Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html) | [Rate limiting](./rate-limiting-and-resource-exhaustion.md) |
| GraphQL introspection / depth abuse | [GraphQL](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html) | [Webhooks, GraphQL & gRPC](./webhooks-graphql-and-grpc.md) |
| Unsigned / replayable webhooks | [Webhook Security](https://cheatsheetseries.owasp.org/cheatsheets/Webhook_Security_Cheat_Sheet.html) | [Webhooks, GraphQL & gRPC](./webhooks-graphql-and-grpc.md) |
| HTTP request smuggling | [HTTP Request Smuggling Prevention](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Prevention_Cheat_Sheet.html) | [Methodology](./methodology.md) |
| Dangling DNS / subdomain takeover | [Subdomain Takeover Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html) | [Cloud](../Cloud/README.md) |
| Vulnerable / unpinned dependencies | [Vulnerable Dependency Management](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html) | [SBOM & dependency analysis](../ContainerSecurity/sbom-and-dependency-analysis.md) |
| Over-privileged GitHub Actions workflow | [GitHub Actions Security](https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html) | [CI/CD & GitHub Actions](../ContainerSecurity/ci-cd-threat-model-and-github-actions.md) |
| Container running as root / privileged | [Docker Security](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html) | [Containers](../ContainerSecurity/containers.md) |
| Prompt injection in an LLM feature | [LLM Prompt Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) | [LLM evaluation](../AI/llm-security-evaluation-promptfoo.md) |
| Missing security event logging | [Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) · [Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html) | [Detection engineering](../IncidentResponse/DetectionEngineering/README.md) |

<a id="complete-catalog-by-topic"></a>
## 🗂️ Complete Catalog By Topic

All 143 entries in the [alphabetical index](https://cheatsheetseries.owasp.org/Glossary.html) on the review date:
139 current cheat sheets, each in exactly one topic group, and 4 retired entries listed last with their replacements.
The notes are PNWC summaries of when to use each sheet, checked against the sheet's source text; they are not excerpts,
and the cheat sheet itself is the authority. OWASP adds and renames sheets over time,
so re-check the index when this page's review date gets old.

### Secure Design, Architecture & SDLC

**Pair with in this guide:** [API threat modeling](./api-threat-modeling.md) · [Methodology](./methodology.md) · [Network segmentation](../Documentation/network-segmentation-dmz-acl-vlan.md) · [Findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [Threat Modeling](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) | Running a structured threat model before or during design |
| [Abuse Case](https://cheatsheetseries.owasp.org/cheatsheets/Abuse_Case_Cheat_Sheet.html) | Turning attacker goals into testable abuse cases and requirements |
| [Attack Surface Analysis](https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html) | Inventorying entry points and tracking how the surface changes |
| [Secure Product Design](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html) | Security principles to apply at the product and feature design stage |
| [Secure Application Development](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Application_Development_Cheat_Sheet.html) | Routing an application's architecture to the cheat sheets that apply to it |
| [Secure Code Review](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html) | Planning and running manual security code review |
| [Business Logic Security](https://cheatsheetseries.owasp.org/cheatsheets/Business_Logic_Security_Cheat_Sheet.html) | Workflow abuse, race conditions and logic flaws scanners miss |
| [Microservices Security](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html) | Service-to-service authentication, authorization and logging |
| [Microservices Security Architecture Docs](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_based_Security_Arch_Doc_Cheat_Sheet.html) | Documenting a microservice architecture so it can be reviewed |
| [Micro Frontend Security](https://cheatsheetseries.owasp.org/cheatsheets/Micro_Frontend_Security_Cheat_Sheet.html) | Isolation and trust between independently deployed front-ends |
| [Multi-Tenant Security](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html) | Tenant isolation for SaaS data, compute and identity |
| [Zero Trust Architecture](https://cheatsheetseries.owasp.org/cheatsheets/Zero_Trust_Architecture_Cheat_Sheet.html) | Applying zero-trust principles to application and network design |
| [Secure Cloud Architecture](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Cloud_Architecture_Cheat_Sheet.html) | Cloud design patterns, trust boundaries and shared responsibility |
| [Network Segmentation](https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html) | Segmenting application tiers and limiting lateral movement |
| [Legacy Application Management](https://cheatsheetseries.owasp.org/cheatsheets/Legacy_Application_Management_Cheat_Sheet.html) | Containing risk in systems you cannot easily patch or replace |
| [Virtual Patching](https://cheatsheetseries.owasp.org/cheatsheets/Virtual_Patching_Cheat_Sheet.html) | Interim WAF/IPS mitigations while a code fix is pending |
| [Vulnerability Disclosure](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html) | Running or participating in a disclosure process |
| [User Privacy Protection](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html) | Privacy-protective defaults for users and their data |
| [Security Terminology](https://cheatsheetseries.owasp.org/cheatsheets/Security_Terminology_Cheat_Sheet.html) | Consistent wording for encoding, escaping, sanitization and related terms |

### Authentication & Identity

**Pair with in this guide:** [OAuth 2.0 & OIDC implementation](./oauth-oidc-implementation.md) · [Security keys & passkeys](../Cryptography/security-keys-passkeys.md) · [Password auditing](../Documentation/wordlists-password-auditing.md) · [Cloud identity](../Cloud/Identity/README.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) | Login, credential handling, error messages and account lockout |
| [Authentication Patterns](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Patterns_Cheat_Sheet.html) | Choosing an authentication architecture pattern |
| [Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html) | Choosing and implementing MFA factors and recovery |
| [Passkey Security](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html) | Deploying passkeys / WebAuthn safely |
| [Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) | Hashing algorithms and parameters for stored passwords |
| [Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) | Secure password reset flows and tokens |
| [Security Questions](https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html) | Legacy only: NIST SP 800-63B-4 no longer accepts them as an authentication factor |
| [Credential Stuffing Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html) | Defending logins against credential stuffing and password spraying |
| [Email Validation & Verification](https://cheatsheetseries.owasp.org/cheatsheets/Email_Validation_and_Verification_Cheat_Sheet.html) | Validating addresses and proving ownership |
| [SAML Security](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html) | SAML assertion validation and common SSO pitfalls |
| [OAuth 2.0](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html) | OAuth 2.0 client and authorization-server hardening |
| [JSON Web Token](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html) | JWT validation, algorithm confusion and token storage |
| [JAAS](https://cheatsheetseries.owasp.org/cheatsheets/JAAS_Cheat_Sheet.html) | Java Authentication and Authorization Service configuration |
| [Identity Propagation Patterns](https://cheatsheetseries.owasp.org/cheatsheets/Identity_Propagation_Patterns_Cheat_Sheet.html) | Carrying user identity safely across service hops |
| [Workload Identity Federation](https://cheatsheetseries.owasp.org/cheatsheets/Workload_Identity_Federation_Cheat_Sheet.html) | Replacing stored cloud credentials in CI/CD with federated (OIDC) workload identity |

### Authorization & Access Control

**Pair with in this guide:** [API authorization](./api-authorization.md) · [A01 Broken Access Control](./owasp-top-10.md#a01-broken-access-control) · [Secure API lab](./labs/secure-api/README.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) | Core rules: deny by default, check every request, least privilege |
| [Authorization Patterns](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Patterns_Cheat_Sheet.html) | Where to place policy decision (PDP) and enforcement (PEP) points |
| [Authorization Decisions & Output Handling](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Decisions_And_Output_Handling_Cheat_Sheet.html) | Applying PDP decisions at enforcement points before data is released (incl. OpenID AuthZEN) |
| [Authorization Policy & Data Distribution](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Policy_And_Data_Distribution_Cheat_Sheet.html) | Keeping the policy and attribute data behind decisions accurate and current |
| [Authorization Testing Automation](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Testing_Automation_Cheat_Sheet.html) | Automating authorization matrix tests |
| [Authorization Regression Testing](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Regression_Testing_Cheat_Sheet.html) | Keeping access-control fixes from regressing |
| [IDOR Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) | Object-level authorization (BOLA / IDOR) |
| [Transaction Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html) | Step-up confirmation for sensitive transactions |
| [Mass Assignment](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html) | Binding only allow-listed fields from requests |

### Browser, Session & Front-End Security

**Pair with in this guide:** [Session & token lifecycle](./session-and-token-lifecycle.md) · [A02 Security Misconfiguration](./owasp-top-10.md#a02-security-misconfiguration)

| Cheat Sheet | Use It For |
| --- | --- |
| [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) | Session IDs, cookie attributes, rotation and timeouts |
| [Cookie Theft Mitigation](https://cheatsheetseries.owasp.org/cheatsheets/Cookie_Theft_Mitigation_Cheat_Sheet.html) | Detecting and limiting stolen session cookies |
| [CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) | Tokens, SameSite and other CSRF defenses |
| [Clickjacking Defense](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html) | frame-ancestors and X-Frame-Options |
| [Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) | Building and rolling out a CSP |
| [HTTP Security Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) | Which response headers to set or remove |
| [HTTP Strict Transport Security](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html) | HSTS deployment and preload considerations |
| [CORS Security](https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html) | Safe cross-origin resource sharing configuration |
| [XS-Leaks](https://cheatsheetseries.owasp.org/cheatsheets/XS_Leaks_Cheat_Sheet.html) | Cross-site leak side channels and isolation headers |
| [HTML5 Security](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html) | postMessage, storage, sandboxed frames and other HTML5 APIs |
| [Web Front-End Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Frontend_Security_Cheat_Sheet.html) | Client-side code risks (formerly the AJAX cheat sheet) |
| [DOM Clobbering Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_Clobbering_Prevention_Cheat_Sheet.html) | Preventing injected markup from overwriting DOM globals |
| [Third-Party JavaScript Management](https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html) | Governing marketing/analytics tags and other third-party scripts |
| [Browser Extension Vulnerabilities](https://cheatsheetseries.owasp.org/cheatsheets/Browser_Extension_Vulnerabilities_Cheat_Sheet.html) | Security issues specific to browser extensions |
| [Unvalidated Redirects & Forwards](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html) | Open redirect prevention |

### Injection & Output Encoding

**Pair with in this guide:** [sqlmap guide](./sqlmap-guide.md) · [A05 Injection](./owasp-top-10.md#a05-injection) · [Methodology](./methodology.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html) | General injection defenses across interpreters |
| [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) | Prepared statements and other SQLi defenses |
| [Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html) | Parameterized query examples by language |
| [NoSQL Security](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html) | NoSQL injection and database hardening |
| [LDAP Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html) | Escaping and safe LDAP query construction |
| [OS Command Injection Defense](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html) | Avoiding shell invocation and safe argument handling |
| [XPath Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XPath_Injection_Prevention_Cheat_Sheet.html) | Parameterized XPath queries |
| [SSTI Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html) | Template-engine sandboxing and avoiding user-controlled templates |
| [XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) | Context-aware output encoding and safe sinks |
| [DOM-Based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html) | Client-side sources, sinks and safe DOM APIs |
| [XSS Filter Evasion](https://cheatsheetseries.owasp.org/cheatsheets/XSS_Filter_Evasion_Cheat_Sheet.html) | Why blocklist filters fail; use only in authorized testing |
| [Prototype Pollution Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html) | JavaScript object-merging and prototype risks |

### Input Handling, Parsers & Server-Side Requests

**Pair with in this guide:** [File upload & parser boundaries](./file-upload-and-parser-boundaries.md) · [Methodology](./methodology.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html) | Allow-list validation at trust boundaries |
| [Bean Validation](https://cheatsheetseries.owasp.org/cheatsheets/Bean_Validation_Cheat_Sheet.html) | Java Bean Validation annotations for input rules |
| [Deserialization](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html) | Unsafe deserialization by language and safer formats |
| [XML Security](https://cheatsheetseries.owasp.org/cheatsheets/XML_Security_Cheat_Sheet.html) | Parser hardening, schema validation and XML attacks |
| [XXE Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html) | Disabling external entities per parser and language |
| [File Upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html) | Validating, storing and serving uploaded files |
| [Path Traversal Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html) | Canonicalizing and constraining file paths |
| [Server-Side Document & Media Rendering](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Document_and_Media_Rendering_Cheat_Sheet.html) | Risks of converting or rendering untrusted documents and media |
| [SSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) | Allow-listing outbound requests and blocking internal targets |
| [HTTP Request Smuggling Prevention](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Prevention_Cheat_Sheet.html) | Front-end/back-end HTTP parsing desync |
| [Web Cache Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html) | Cache poisoning and cache deception |

### APIs, Web Services & Abuse Resistance

**Pair with in this guide:** [Webhooks, GraphQL & gRPC](./webhooks-graphql-and-grpc.md) · [Rate limiting & resource exhaustion](./rate-limiting-and-resource-exhaustion.md) · [API threat modeling](./api-threat-modeling.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [REST Security](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html) | Building and hardening REST APIs |
| [REST Assessment](https://cheatsheetseries.owasp.org/cheatsheets/REST_Assessment_Cheat_Sheet.html) | Assessing web services and REST APIs during a test |
| [GraphQL](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html) | Query limits, introspection and authorization for GraphQL |
| [gRPC Security](https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html) | Authentication, TLS and reflection for gRPC services |
| [WebSocket Security](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html) | Origin checks, authentication and message validation |
| [Web Service Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Service_Security_Cheat_Sheet.html) | SOAP/XML web service protections |
| [Webhook Security](https://cheatsheetseries.owasp.org/cheatsheets/Webhook_Security_Cheat_Sheet.html) | Signing, verifying and replay-protecting webhooks |
| [Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html) | Application-layer resource exhaustion defenses |
| [Bot Management & Anti-Automation](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html) | Detecting and slowing automated abuse |

### Cryptography, TLS & Secrets

**Pair with in this guide:** [Applied cryptography](../Cryptography/applied-crypto.md) · [Cryptography section](../Cryptography/README.md) · [Workload identity & secrets](../ContainerSecurity/workload-identity-and-secrets.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html) | Encrypting data at rest and choosing algorithms |
| [Key Management](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html) | Key generation, storage, rotation and destruction |
| [Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) | Vaults, injection and rotation of application secrets |
| [Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) | TLS configuration for applications |
| [Pinning](https://cheatsheetseries.owasp.org/cheatsheets/Pinning_Cheat_Sheet.html) | When certificate/public-key pinning is and is not appropriate |
| [Post-Quantum Cryptography](https://cheatsheetseries.owasp.org/cheatsheets/Post_Quantum_Cryptography_Cheat_Sheet.html) | Planning migration to post-quantum algorithms |

### Logging, Errors & Monitoring

**Pair with in this guide:** [Secure error handling](./secure-error-handling.md) · [SIEM](../IncidentResponse/SIEM/README.md) · [Detection engineering](../IncidentResponse/DetectionEngineering/README.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) | What to log, what never to log and how to protect logs |
| [Application Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html) | A standard event vocabulary that SIEM rules can key on |
| [Error Handling](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html) | Generic client errors with detailed server-side records |

### Supply Chain, CI/CD, Containers & Infrastructure

**Pair with in this guide:** [Software supply chain assessment](../ContainerSecurity/software-supply-chain-assessment.md) · [SBOM & dependency analysis](../ContainerSecurity/sbom-and-dependency-analysis.md) · [CI/CD & GitHub Actions](../ContainerSecurity/ci-cd-threat-model-and-github-actions.md) · [Containers](../ContainerSecurity/containers.md) · [Kubernetes](../ContainerSecurity/kubernetes.md) · [Cloud](../Cloud/README.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [Software Supply Chain Security](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html) | End-to-end supply-chain controls |
| [Vulnerable Dependency Management](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html) | Tracking and remediating vulnerable dependencies |
| [Dependency Graph & SBOM](https://cheatsheetseries.owasp.org/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html) | Generating and using SBOMs and dependency graphs |
| [npm Security](https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html) | npm package and registry hygiene |
| [CI/CD Security](https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html) | Pipeline isolation, secrets and artifact integrity |
| [GitHub Actions Security](https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html) | Preventing attacker-controlled code execution in (mainly public-repo) workflows |
| [Infrastructure as Code Security](https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html) | Scanning and reviewing IaC templates |
| [Docker Security](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html) | Docker daemon, image and runtime hardening |
| [Node.js Docker](https://cheatsheetseries.owasp.org/cheatsheets/NodeJS_Docker_Cheat_Sheet.html) | Building minimal, non-root Node.js images |
| [Kubernetes Security](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html) | Cluster, workload and RBAC hardening |
| [Serverless / FaaS Security](https://cheatsheetseries.owasp.org/cheatsheets/Serverless_FaaS_Security_Cheat_Sheet.html) | Function permissions, triggers and event injection |
| [Database Security](https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html) | Securely configuring SQL servers (MySQL, PostgreSQL, MariaDB, SQL Server) |
| [Subdomain Takeover Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html) | Dangling DNS records and decommissioning |
| [C-Based Toolchain Hardening](https://cheatsheetseries.owasp.org/cheatsheets/C-Based_Toolchain_Hardening_Cheat_Sheet.html) | Compiler and linker hardening flags |

### Languages & Frameworks

**Pair with in this guide:** [Methodology](./methodology.md) · [Curated developer docs](../Documentation/curated-technical-docs.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [DotNet Security](https://cheatsheetseries.owasp.org/cheatsheets/DotNet_Security_Cheat_Sheet.html) | .NET and ASP.NET Core |
| [Java Security](https://cheatsheetseries.owasp.org/cheatsheets/Java_Security_Cheat_Sheet.html) | Java platform security |
| [JavaScript & TypeScript Security](https://cheatsheetseries.owasp.org/cheatsheets/JavaScript_and_TypeScript_Security_Cheat_Sheet.html) | JS/TS language-level pitfalls |
| [Node.js Security](https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html) | Node.js applications |
| [React Security](https://cheatsheetseries.owasp.org/cheatsheets/React_Security_Cheat_Sheet.html) | React applications |
| [Next.js Security](https://cheatsheetseries.owasp.org/cheatsheets/Nextjs_Security_Cheat_Sheet.html) | Next.js applications |
| [Django Security](https://cheatsheetseries.owasp.org/cheatsheets/Django_Security_Cheat_Sheet.html) | Django applications |
| [Django REST Framework](https://cheatsheetseries.owasp.org/cheatsheets/Django_REST_Framework_Cheat_Sheet.html) | DRF APIs |
| [FastAPI Security](https://cheatsheetseries.owasp.org/cheatsheets/FastAPI_Security_Cheat_Sheet.html) | FastAPI services |
| [Laravel](https://cheatsheetseries.owasp.org/cheatsheets/Laravel_Cheat_Sheet.html) | Laravel applications |
| [Symfony](https://cheatsheetseries.owasp.org/cheatsheets/Symfony_Cheat_Sheet.html) | Symfony applications |
| [Ruby on Rails](https://cheatsheetseries.owasp.org/cheatsheets/Ruby_on_Rails_Cheat_Sheet.html) | Rails applications |
| [PHP Configuration](https://cheatsheetseries.owasp.org/cheatsheets/PHP_Configuration_Cheat_Sheet.html) | php.ini hardening |

### AI, LLM & Agent Security

**Pair with in this guide:** [Agent threat modeling](../AI/agent-threat-modeling-and-security.md) · [MCP tooling & permissions](../AI/mcp-tooling-and-permissions.md) · [RAG & knowledge engineering](../AI/rag-and-knowledge-engineering.md) · [LLM evaluation with promptfoo](../AI/llm-security-evaluation-promptfoo.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [LLM Prompt Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) | Direct and indirect prompt injection defenses |
| [AI Agent Security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) | Tool permissions, autonomy limits and oversight for agents |
| [MCP Security](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html) | Securing Model Context Protocol servers and clients |
| [RAG Security](https://cheatsheetseries.owasp.org/cheatsheets/RAG_Security_Cheat_Sheet.html) | Retrieval-augmented generation data and access risks |
| [Secure AI Model Ops](https://cheatsheetseries.owasp.org/cheatsheets/Secure_AI_Model_Ops_Cheat_Sheet.html) | Model supply chain, deployment and operations |
| [Secure Coding with AI](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Coding_with_AI_Cheat_Sheet.html) | Reviewing and constraining AI-assisted code |
| [Verifying Third-Party Agent Execution Evidence](https://cheatsheetseries.owasp.org/cheatsheets/Verifying_Third_Party_Agent_Execution_Evidence_Cheat_Sheet.html) | Checking evidence that an external agent did what it claims |
| [AML & Sanctions for AI Agent Payments](https://cheatsheetseries.owasp.org/cheatsheets/AML_Sanctions_AI_Agent_Payments_Cheat_Sheet.html) | Compliance controls when agents initiate payments |
| [AI-Powered Advertising Systems Security](https://cheatsheetseries.owasp.org/cheatsheets/AI-Powered_Advertising_Systems_Security_Cheat_Sheet.html) | Security of AI-driven ad platforms |

### Mobile, Payments & Specialized Systems

**Pair with in this guide:** [Mobile pentest SOP](../Mobile/mobile_pentest_sop.md) · [PCI DSS scoping](../Compliance/pci-dss-scoping.md) · [Hardware hacking](../HardwareHacking/README.md)

| Cheat Sheet | Use It For |
| --- | --- |
| [Mobile Application Security](https://cheatsheetseries.owasp.org/cheatsheets/Mobile_Application_Security_Cheat_Sheet.html) | Mobile app development baseline (pairs with OWASP MASVS) |
| [Third-Party Payment Gateway Integration](https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Payment_Gateway_Integration_Cheat_Sheet.html) | Integrating hosted payment providers safely |
| [Automotive Security](https://cheatsheetseries.owasp.org/cheatsheets/Automotive_Security_Cheat_Sheet.html) | Vehicle and connected-car systems |
| [Drone Security](https://cheatsheetseries.owasp.org/cheatsheets/Drone_Security_Cheat_Sheet.html) | UAV, ground-station and link security |

### Retired & Redirected Entries

These still appear in OWASP's index but only point elsewhere. Cite the replacement, not the stub.

| Index Entry | Status | Use Instead |
| --- | --- | --- |
| [Access Control](https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html) | Deprecated upstream | [Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) |
| [Transport Layer Protection](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html) | Deprecated upstream | [Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) |
| [TLS Cipher String](https://cheatsheetseries.owasp.org/cheatsheets/TLS_Cipher_String_Cheat_Sheet.html) | Deprecated upstream | [Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) |
| [Injection Prevention in Java](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_in_Java_Cheat_Sheet.html) | Content moved | [Java Security](https://cheatsheetseries.owasp.org/cheatsheets/Java_Security_Cheat_Sheet.html) |

<a id="offline--homelab-mirror"></a>
## 🌐 Offline & Homelab Mirror

The project publishes a ZIP build of the whole site and can also be built from source. A local copy
is handy on client sites with restricted internet, in an air-gapped lab, or behind your homelab
reverse proxy.

### Option 1 - Official Offline Bundle

```bash
# Download the prebuilt offline site (linked from the project README)
mkdir -p ~/mirrors/owasp-cheatsheets && cd ~/mirrors/owasp-cheatsheets
curl -fL -o bundle.zip https://cheatsheetseries.owasp.org/bundle.zip
sha256sum bundle.zip | tee bundle.zip.sha256   # record what you mirrored and when
unzip -q -o bundle.zip            # the archive contains a top-level site/ folder

# Serve on loopback only
python3 -m http.server 8000 --bind 127.0.0.1 --directory site
```

> [!NOTE]
> OWASP does not publish a separate checksum for `bundle.zip`; the hash above only lets you tell
> your own snapshots apart. Re-download to pick up new or renamed cheat sheets.

### Option 2 - Build From Source

Per the [project README](https://github.com/OWASP/CheatSheetSeries#local-build-) (Python 3 required):

```bash
git clone --depth 1 https://github.com/OWASP/CheatSheetSeries.git
cd CheatSheetSeries
make generate-site
make serve   # serves ./generated/site on port 8000
```

> [!NOTE]
> `make serve` runs `python3 -m http.server` without `--bind`, so it listens on every interface.
> On a shared network, run `python3 -m http.server 8000 --bind 127.0.0.1 -d generated/site` instead.

### Option 3 - Container

Also from the [project README](https://github.com/OWASP/CheatSheetSeries#container-build); Podman works the same way:

```bash
git clone --depth 1 https://github.com/OWASP/CheatSheetSeries.git
cd CheatSheetSeries
docker build -t cheatsheetseries .
docker run --name cheatsheetseries -p 8000:8000 cheatsheetseries
```

> [!WARNING]
> `-p 8000:8000` publishes on every host interface. On a shared or client network, publish to
> loopback (`-p 127.0.0.1:8000:8000`) and put it behind your existing reverse proxy and
> authentication, as described in the [homelab guide](../Homelab/README.md).

<a id="keeping-current"></a>
## 🌐 Keeping Current

| Method | How |
| --- | --- |
| RSS | Subscribe to the site's [news feed](https://cheatsheetseries.owasp.org/News.xml) in FreshRSS or any reader |
| GitHub | Watch [OWASP/CheatSheetSeries](https://github.com/OWASP/CheatSheetSeries) releases and commits |
| Re-audit this page | Compare the live [alphabetical index](https://cheatsheetseries.owasp.org/Glossary.html) with the catalog above, then update the review date |

> [!TIP]
> When citing a cheat sheet in a client report, note the date you read it. The sheets are living
> documents, and an OWASP Top 10 or ASVS version number is the more stable reference for compliance language.

<a id="licensing--reuse"></a>
## ⚖️ Licensing & Reuse

The Cheat Sheet Series is licensed under
[CC BY-SA 4.0](https://github.com/OWASP/CheatSheetSeries/blob/master/LICENSE.md). This page **links**
to the cheat sheets and adds original PNWC summaries rather than copying their text. If you excerpt a
cheat sheet into a report, training deck or derivative guide, attribute OWASP, link the source and
license, and release adapted material under the same terms. See [LEGAL.md](../LEGAL.md).

## ⚙️ Function

- Catalogs all **143** entries in OWASP's index: **139** current cheat sheets, each with a one-line note on when to use it, plus **4** retired stubs with their replacements.
- Maps the **Top 10:2025** categories to cheat sheets (OWASP's own index still maps the 2021 list).
- Gives a **finding → fix** lookup for writing remediation in assessment reports.
- Shows how to keep an **offline / homelab mirror** and how to track updates.

## 🏆 Goal

When a test turns up a weakness, or a design review raises a question, a reader can go from
the risk to the authoritative OWASP fix and to the matching PNWC guide in one hop.

<a id="see-also"></a>
## 📎 See Also

- [OWASP Top 10 deep-dive](./owasp-top-10.md) - risk classes with testing and defense
- [OWASP ASVS/WSTG mapping & Nuclei](./owasp-assessment-and-nuclei.md) - verification requirements and test methods
- [Web application testing methodology](./methodology.md) - where each cheat sheet fits in an assessment
- [Secure API lab](./labs/secure-api/README.md) - vulnerable vs fixed implementations to check fixes against
- [Upstream security projects register](../Documentation/upstream-security-projects-register.md) - provenance and license notes
- [Glossary](../GLOSSARY.md) - acronyms used above

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
