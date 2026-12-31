# 🧭 Web Application Penetration Testing Methodology

> [!CAUTION]
> **Authorized use only.** This methodology is for authorized penetration testing,
> education, and defensive research. Only test applications you own or have
> **explicit written permission** and a signed scope to assess. See
> [LEGAL.md](../LEGAL.md).

**Standards and reporting companion:** [OWASP ASVS 5.0.0, WSTG scenarios and reviewed Nuclei templates](owasp-assessment-and-nuclei.md) provide versioned controls and source provenance for the testing phases below; [findings workflow](../PlayBooks/assessment-findings-lifecycle.md) tracks verification and retests.

## 🎯 Purpose

A repeatable, phase-by-phase methodology for authorized web application assessments -
from scoping through reporting - aligned with the OWASP Web Security Testing Guide.

## ⚙️ Function

Covers pre-engagement scoping, reconnaissance and mapping, a practical Burp Suite
workflow, configuration/authentication/authorization/input/business-logic testing,
API and GraphQL testing, and reporting. Complements the
[OWASP Top 10 deep-dive](owasp-top-10.md), which details the individual risk classes.

## 🏆 Goal

Enable a tester to run a consistent, thorough web assessment that maps findings to
OWASP/CWE with reproducible evidence and actionable remediation.

## 📋 When To Use

- Executing an authorized web application or API penetration test
- Standardizing a team's web testing workflow and tooling
- Preparing a scoped methodology for a client engagement

## 📑 Table Of Contents

- [Phase 0: Scoping & Rules Of Engagement](#-phase-0-scoping--rules-of-engagement)
- [Phase 1: Reconnaissance & Mapping](#-phase-1-reconnaissance--mapping)
- [Phase 2: Burp Suite Workflow](#-phase-2-burp-suite-workflow)
- [Phase 3: Configuration & Deployment Testing](#-phase-3-configuration--deployment-testing)
- [Phase 4: Authentication & Session Testing](#-phase-4-authentication--session-testing)
- [Phase 5: Authorization Testing](#️-phase-5-authorization-testing)
- [Phase 6: Input & Injection Testing](#-phase-6-input--injection-testing)
- [Phase 7: Business Logic Testing](#-phase-7-business-logic-testing)
- [Phase 8: API & GraphQL Testing](#-phase-8-api--graphql-testing)
- [Phase 9: Reporting](#-phase-9-reporting)
- [Tooling Reference](#️-tooling-reference)
- [Resources](#-resources)
- [See Also](#-see-also)

<a id="phase-0-scoping--rules-of-engagement"></a>
## 🔭 Phase 0: Scoping & Rules Of Engagement

Do not send test traffic until the engagement owner has documented the
authorization, target boundary, allowed methods, and safeguards.

```mermaid
flowchart LR
    A[Confirm written<br/>authorization] --> S[Record included and<br/>excluded assets]
    S --> M[Agree methods, windows,<br/>limits, and data handling]
    M --> C[Set test accounts,<br/>contacts, and stop conditions]
    C --> G{Scope and safeguards<br/>are clear?}
    G -->|Yes| T[Begin only the<br/>approved assessment]
    G -->|No or changed| H[Pause and obtain<br/>clarification]
```

- Confirm authorization from the appropriate engagement owner and record
  in-scope hosts, applications, accounts, environments, dates, exclusions, and
  third-party or cloud-service constraints.
- Agree testing windows, request and concurrency limits, permitted techniques,
  prohibited actions, handling of sensitive data, and whether any disruptive
  testing is allowed. Destructive testing should not be assumed to be permitted.
- Identify synthetic test accounts and records, an emergency contact, escalation
  path, stop conditions, and cleanup or rollback procedures.
- Keep written scope and changes available to the team. It defines the agreed
  engagement boundary; it does not by itself determine whether every action is
  lawful or override applicable law, contracts, or third-party restrictions.
  If a target, method, or impact is unclear or changes, pause and obtain
  clarification. See [LEGAL.md](../LEGAL.md) and the
  [OSINT Playbook](../OSINT/Playbook/README.md) for related guidance.

<a id="phase-1-reconnaissance--mapping"></a>
## 🔍 Phase 1: Reconnaissance & Mapping

Map the approved application before vulnerability testing. Discovery produces
leads and an assessment inventory; it does not expand the authorized target set.

```mermaid
flowchart LR
    S[Approved hosts and<br/>excluded assets] --> P[Collect passive hints<br/>and supplied documentation]
    P --> V[Verify each candidate<br/>against written scope]
    V --> A[Map in-scope routes,<br/>parameters, and roles]
    A --> I[Build endpoint and<br/>per-role inventory]
    I --> T[Use inventory to<br/>plan later phases]
```

- **Passive hints:** review approved public sources, supplied architecture/API
  documents, and ordinary responses from in-scope application use for technology,
  endpoints, and likely data flows. A discovered subdomain or third-party host is
  only a lead; verify its authorization before contacting it. Treat apparent
  secrets in client-side code as sensitive exposure evidence; do not use them to
  access systems.
- **Active mapping:** within the confirmed hosts and allowed paths, walk
  authenticated and unauthenticated flows, record methods, parameters, forms,
  API calls, multi-step workflows, and role-specific functions. Use crawlers or
  content discovery only within agreed request rates, time windows, and exclusions.
  Avoid unbounded wordlists or requests that may create load or modify data.
- **Output:** maintain an endpoint/parameter inventory with source, timestamp,
  authentication state, role, method, data sensitivity, and scope status. Record
  untested routes and uncertainty; use the inventory to plan later phases, not
  as proof that every discovered route is authorized or vulnerable.
- **Reference:** [OWASP WSTG v4.2 — Identify Application Entry Points](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/01-Information_Gathering/06-Identify_Application_Entry_Points/)
  and the [Domain/IP Recon guide](../OSINT/scripts/Domain_IP_Recon.md).

<a id="phase-2-burp-suite-workflow"></a>
## 🔄 Phase 2: Burp Suite Workflow

Burp Suite is one option for intercepting and reviewing web traffic. Its settings
are operational safeguards; they do not replace written authorization, target
verification, or the agreed rules of engagement.

1. **Proxy setup:** use Burp's preconfigured browser where suitable. If using an
   external browser, use a dedicated test profile for Burp's CA certificate and
   remove its trust after the engagement; do not install the test CA broadly.
2. **Target scope:** define approved hosts and paths and configure applicable
   tools accordingly. Scope filters and steers Burp tools but does not itself
   grant authorization or block every out-of-scope request. Where supported,
   enable **Drop all out-of-scope requests** and still review redirects,
   destinations, extensions, and manual requests against the signed scope.
   See [PortSwigger scope settings](https://portswigger.net/burp/documentation/desktop/tools/target/scope)
   and [out-of-scope handling](https://portswigger.net/burp/documentation/desktop/settings/project/scope).
3. **Crawl and map:** browse only approved application paths and review requests
   before replaying or modifying them. Protect captured traffic as sensitive
   assessment evidence.
4. **Repeater:** use designated test accounts and records to examine individual
   requests; verify resulting state and stop if behavior risks unintended impact.
5. **Intruder and active scanning:** use only within explicit scope and approved
   request limits. Configure concurrency and delays to avoid excess load. Do not
   run password guessing against real users or destructive payloads unless
   separately authorized and controlled. See [Intruder resource pools](https://portswigger.net/burp/documentation/desktop/tools/intruder/configure-attack/resource-pool).
6. **Decoder and Comparer:** use for local transformations and response
   comparisons; avoid sending secrets to external decoding services.
7. **Extensions:** install only organization-approved extensions. Review source,
   maintenance, permissions, and data handling; extensions can send or retain
   captured application data.
8. **Scanner:** automated active scans can generate many requests and alter
   application state. Set the target, schedule, and limits before running, then
   manually validate candidates.

![Workflow showing authorization, target boundaries, Burp scope settings, request review, and stop conditions](../assets/diagrams/webapp-authorization-scope-gates.svg)

*Conceptual workflow: configure scope as an operational safeguard, while written authorization and review of each action remain the controlling boundaries.*

> [!TIP]
> Automated tools can identify candidates, but they do not establish complete
> authorization or business-logic coverage; manually verify results against the
> application's intended behavior and approved test identities.

<a id="phase-3-configuration--deployment-testing"></a>
## 🧪 Phase 3: Configuration & Deployment Testing

Maps to [A02 Security Misconfiguration](owasp-top-10.md#a02-security-misconfiguration)
and [A04 Cryptographic Failures](owasp-top-10.md#a04-cryptographic-failures).
Assess effective settings in the approved environment against its requirements;
a missing or permissive-looking header alone does not establish impact.

```mermaid
flowchart LR
    S[Confirm environment<br/>and approved targets] --> T[Review TLS, certificates,<br/>headers, cookies, and CORS]
    T --> X[Check scoped exposed<br/>routes, files, and defaults]
    X --> B[Compare with baseline<br/>and intended behavior]
    B --> E[Record evidence,<br/>impact, and exceptions]
    E --> R[Remediate and<br/>retest in scope]
```

- **TLS and browser controls:** verify HTTPS behavior, certificate chain and
  hostname validation, and relevant HSTS behavior. Review CSP,
  `X-Content-Type-Options`, `Referrer-Policy`, framing controls, and cookie
  `Secure`, `HttpOnly`, and `SameSite` attributes in context. Check the
  actual value, duplicates, placement, and browser behavior where relevant.
- **CORS:** use a controlled test origin and the approved browser/application
  context to determine whether an untrusted origin can read sensitive responses,
  including when credentials are involved. Review preflight behavior and
  allowlisted origins, methods, and headers. CORS governs browser access to
  responses; it is not server-side authorization, and an `Origin` value can be
  spoofed by non-browser clients.
- **Exposure and defaults:** within approved hosts and paths, check specifically
  scoped files, backups, debug/sample routes, admin surfaces, and default
  credentials using approved test accounts. Do not broaden discovery beyond the
  signed scope or retrieve sensitive files merely to prove exposure.
- **Evidence:** record the environment, request/response or configuration
  observation, applicable baseline, demonstrated impact, and remediation. See
  the [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
  and [CORS testing guidance](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing/).

**Canonical reference:** cookie attributes, prefixes and `SameSite` are covered in
[Session & token lifecycle](session-and-token-lifecycle.md); error-page and stack-trace exposure in [Secure error handling](secure-error-handling.md).

<a id="phase-4-authentication--session-testing"></a>
## 🧪 Phase 4: Authentication & Session Testing

Maps to [A07 Authentication Failures](owasp-top-10.md#a07-authentication-failures).
Use preapproved synthetic accounts and the agreed rate limits; do not run
credential-stuffing or high-volume guessing against real users or production.

```mermaid
flowchart LR
    S[Confirm scope,<br/>test accounts, and limits] --> L[Test login,<br/>MFA, and throttling]
    L --> R[Test recovery,<br/>enrollment, and fallback]
    R --> I[Authenticate and record<br/>session/token state]
    I --> P[Test privilege change,<br/>expiry, and intended use]
    P --> O[Test logout,<br/>revocation, and reuse]
    O --> E[Record evidence,<br/>state, and gaps]
```

- **Credential controls:** check default and weak-password rejection, breached
  password checks where applicable, account-enumeration behavior, and rate limits
  or progressive delays. Verify protections do not create an easy denial-of-service
  path through blanket account lockout.
- **MFA and recovery:** test enrollment, step-up, recovery, and fallback routes
  for bypasses and unintended differences in assurance. Use the agreed synthetic
  accounts and recovery channels.
- **Session lifecycle:** check that session identifiers rotate after
  authentication and privilege changes; inspect cookie protections; and verify
  idle/absolute expiration, logout, revocation, and reuse behavior.
- **Tokens:** use test tokens to confirm the server validates signature and
  configured algorithm, issuer, audience, lifetime, and required scopes or claims
  for the token's intended use. Test invalid or altered tokens only in the
  approved environment; decoding a JWT is not validation.
- **Evidence:** record the request path, test identity/role, expected and observed
  result, and whether the session or token remains usable afterward. See the
  [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
  and [Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

**Canonical reference:** OAuth 2.0 flows, PKCE, redirect URI matching and ID token
or JWT validation are in [OAuth 2.0 & OIDC implementation](oauth-oidc-implementation.md); session rotation, timeouts, logout and
refresh-token rotation are in [Session & token lifecycle](session-and-token-lifecycle.md). Both are exercised in the
[secure API lab](labs/secure-api/README.md).

<a id="phase-5-authorization-testing"></a>
## ⚠️ Phase 5: Authorization Testing

![Web authorization model contrasting authorized regular-user owned records, another user's records and privileged functions with a server-side subject-object-action decision](../assets/diagrams/webapp-object-authorization-role-matrix.svg)

*Conceptual testing matrix for preapproved synthetic accounts.* [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) explains per-request permission checks. [OWASP API1:2023](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) addresses object-level authorization. See [A01 Broken Access Control](owasp-top-10.md#a01-broken-access-control) for the control model.

Test only the identities, objects, actions, endpoints, and rate limits in the
written scope. Use known test fixtures rather than broad identifier enumeration.

- **Horizontal and tenant boundaries:** use two authorized accounts to verify
  each can access only its own known test objects; check relevant cross-tenant
  boundaries with approved fixtures.
- **Vertical and function access:** request privileged routes and actions directly
  using a lower-privileged test identity. Do not treat hidden links or UI state as
  authorization.
- **Object and property access:** for approved objects, test read, update, delete,
  export, and sensitive-field operations where applicable. Vary HTTP methods and
  request properties only within scope; client-supplied roles or ownership fields
  must not confer permission.
- **Evidence:** for denied reads and writes, capture the response and verify the
  underlying test-object state did not change. Record identity, action, object,
  expected policy, observed result, and coverage gaps. Burp *Autorize* or
  *Auth Analyzer* can help replay requests, but automated results require manual
  verification.

**Canonical reference:** [API authorization](api-authorization.md) covers object, function and property-level
authorization (OWASP API1, API5 and API3:2023) for APIs.

<a id="phase-6-input--injection-testing"></a>
## 🧪 Phase 6: Input & Injection Testing

Maps to [A05 Injection](owasp-top-10.md#a05-injection). Work from the endpoint
inventory and approved data set; use representative, context-specific tests
rather than indiscriminate fuzzing.

```mermaid
flowchart LR
    I[Map input sources<br/>and interpreter sinks] --> C[Classify context:<br/>query, process, template, browser]
    C --> T[Test approved cases<br/>in a controlled environment]
    T --> O[Observe execution,<br/>rendering, and state]
    O --> E[Record evidence<br/>and remediation]
```

- **Coverage:** prioritize inputs that reach SQL/NoSQL queries, operating-system
  processes, templates or directory services, HTML/JavaScript output, and file
  handling. Include reflected, stored, and DOM-based browser paths where
  applicable.
- **Validation:** parameterize query values and verify dynamic query structure
  is constrained; test process invocation using safe, non-impacting cases; and
  verify browser output is safe for its rendering context. Treat input validation
  as business-rule enforcement, not a universal replacement for interpreter-
  specific controls. For uploads, review type/content handling, storage location,
  access controls, and path construction using benign test files.
- **Automation:** tools such as Burp Scanner or SQLMap may help identify
  candidates, but active testing must match the written scope, environment,
  request-rate limits, test data, and impact controls. Confirm findings manually
  and review resulting state. Do not use data extraction, shell, file-write, or
  other intrusive capabilities unless they are separately authorized and
  necessary.
- **Evidence:** preserve the exact test case, affected context, response or
  rendering, resulting state, and remediation. For stored content, use synthetic
  data and confirm removal/cleanup as part of the test plan. See the
  [OWASP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html),
  [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html),
  and [XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html).

**Canonical reference:** uploads, archive extraction and XML parsing are covered in
[File upload & parser boundaries](file-upload-and-parser-boundaries.md).

<a id="phase-7-business-logic-testing"></a>
## 🧪 Phase 7: Business Logic Testing

Maps to [A06 Insecure Design](owasp-top-10.md#a06-insecure-design). These
application-specific flaws abuse legitimate functions and require understanding
the intended policy and state transitions.

```mermaid
flowchart LR
    M[Document intended<br/>rules and state] --> A[Write abuse cases<br/>and invariants]
    A --> S[Choose approved<br/>synthetic data and scope]
    S --> T[Test bounded<br/>negative scenarios]
    T --> V[Verify state, side effects,<br/>and recovery]
    V --> E[Record evidence<br/>and remediation]
```

Use a staging or sandbox environment with synthetic accounts and records wherever
possible. Do not trigger real payments, fulfillment, messages, or other external
side effects unless the rules of engagement explicitly authorize and contain
them.

- **Workflow and state:** try approved skip-step, replay, out-of-order, or
  duplicate-request cases. Verify the server enforces prerequisites and that
  repeated requests do not cause unintended state transitions.
- **Business values and limits:** with test values, check server-side handling of
  quantities, prices, discounts, limits, ownership, and state-dependent fields.
  Do not alter real orders, account balances, or customer records.
- **Automation and concurrency:** review anti-automation on sensitive workflows
  and test bounded limits using test identities. Conduct concurrent state-change
  checks only where the environment, test records, and rules of engagement make
  the effects reversible and safe.
- **Evidence:** define expected invariants before testing, then verify persisted
  state and downstream effects, including cleanup or rollback. Record the
  synthetic identity, test case, expected and observed transition, external
  effects, and residual risk. See the [OWASP WSTG business-logic testing
  guidance](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation/).

**Canonical reference:** [API threat modeling](api-threat-modeling.md) turns intended rules into abuse cases;
[Rate limiting & resource exhaustion](rate-limiting-and-resource-exhaustion.md) covers automated abuse of sensitive business flows (API6:2023).

<a id="phase-8-api--graphql-testing"></a>
## 🧪 Phase 8: API & GraphQL Testing

Use the approved API inventory, specification, and test identities; API routes and
schemas are in scope only when the rules of engagement include them.

```mermaid
flowchart LR
    I[Confirm API hosts,<br/>versions, and schema] --> A[Verify authentication<br/>and function access]
    A --> O[Check object and<br/>property authorization]
    O --> Q[Test input, workflow,<br/>and data exposure]
    Q --> R[Review rate, depth,<br/>breadth, and size limits]
    R --> E[Record results,<br/>coverage, and gaps]
```

- **REST and HTTP APIs:** compare deployed routes with the approved OpenAPI
  inventory; test authentication, function-level access, object-level access,
  property-level read/write permissions, mass assignment, input handling, and
  sensitive data exposure with designated test identities and records. A
  published API specification does not grant permission to test every listed
  host or operation.
- **GraphQL:** review schema visibility and query/mutation behavior. Test
  authorization at relevant resolver, object, and property boundaries;
  introspection availability alone is not proof of a vulnerability. In a
  controlled environment, assess query depth, breadth/aliases, batching,
  pagination, and resource-cost controls using bounded requests. Verify errors
  do not disclose sensitive implementation details.
- **Resource and workflow limits:** test rate, request-size, and operation limits
  without generating denial-of-service load. Check sensitive business flows for
  abuse only with approved synthetic data and reversible effects.
- **Evidence and tools:** use an approved intercepting proxy or API client to
  capture exact requests and responses, identity, route/version, expected access,
  actual outcome, and resulting state. Confirm automated findings manually.
  Map coverage to the [OWASP API Security Top 10:2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/)
  and [GraphQL security guidance](https://graphql.org/learn/security/).

**Canonical reference:** [API authorization](api-authorization.md) (REST authorization and mass assignment),
[Rate limiting & resource exhaustion](rate-limiting-and-resource-exhaustion.md) (rate, size and pagination limits),
[Webhooks, GraphQL & gRPC](webhooks-graphql-and-grpc.md) (GraphQL limits, gRPC, inbound webhooks) and
[Secure error handling](secure-error-handling.md) (Problem Details error bodies) — this phase is a test summary.

---

### Starred References For Authorized web/API Assessments

- [GraphQLmap](https://github.com/swisskyrepo/GraphQLmap) — scriptable GraphQL endpoint exploration and field testing for the approved target scope; use test accounts, non-destructive queries, and rate limits.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) and [HackTricks](https://github.com/HackTricks-wiki/hacktricks) — technique references for planning test cases and finding corresponding mitigations. These contain potentially disruptive examples; **review and adapt**, rather than copying or executing them against production services.

See the API/GraphQL phase above, and record authorization, inputs, impact and reproduction requirements before conducting tests.

<a id="phase-9-reporting"></a>
## 📝 Phase 9: Reporting

```mermaid
flowchart LR
    V[Validate finding<br/>and evidence] --> R[Redact sensitive data<br/>and record scope]
    R --> S[Explain impact,<br/>severity, and confidence]
    S --> O[Assign remediation<br/>owner and action]
    O --> T[Retest the change<br/>against the original case]
    T -->|Resolved| C[Close with evidence]
    T -->|Not resolved or accepted| X[Track residual risk,<br/>owner, and next review]
```

- **Finding record:** include a concise title, affected application/version and
  endpoint, preconditions, reproducible steps, observed behavior, impact,
  evidence, confidence, and actionable remediation. Distinguish directly
  observed facts from inferred consequences.
- **Evidence handling:** use designated test identities and synthetic data where
  possible. Redact tokens, credentials, personal data, and unrelated customer
  content; store any necessary unredacted evidence only through the approved
  secure evidence process. Preserve enough context to reproduce the result
  without exposing secrets.
- **Severity and mapping:** explain severity using the engagement's agreed
  methodology. If using CVSS, identify the version and relevant vector; treat the
  score as one input alongside business context and exploitability. Map to
  applicable [OWASP Top 10](owasp-top-10.md) categories and CWE IDs, and label
  uncertainty, exclusions, and coverage limitations.
- **Report and follow-up:** separate confirmed vulnerabilities from observations
  and recommendations. Provide an executive summary and prioritized actions
  with owners and target dates. Retest the original case after remediation and
  record the result; track accepted residual risk with an owner and review date.
  See the repository's [assessment findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md).

## 🛠️ Tooling Reference

| Tool | Role |
|------|------|
| [Burp Suite](https://portswigger.net/burp) | Interception proxy, repeater, intruder, scanner |
| [ZAP](https://www.zaproxy.org/) (formerly OWASP ZAP; "ZAP by Checkmarx" since 2024) | Open-source proxy/scanner alternative |
| [ffuf](https://github.com/ffuf/ffuf) / [feroxbuster](https://github.com/epi052/feroxbuster) | Content & parameter discovery |
| [sqlmap](https://sqlmap.org/) | SQL injection confirmation/exploitation |
| [nuclei](https://github.com/projectdiscovery/nuclei) | Template-based vulnerability scanning |
| [Postman](https://www.postman.com/) | API request crafting |
| [jwt_tool](https://github.com/ticarpi/jwt_tool) | JWT analysis and attacks |

## 📚 Resources

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) - the definitive methodology
- [OWASP API Security Top 10](https://owasp.org/API-Security/) - API-specific risks
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) - verification requirements
- [PortSwigger Web Security Academy](https://portswigger.net/web-security) - hands-on labs

<a id="related-files"></a>
## 📎 See Also

- [WebAppSecurity/owasp-cheat-sheet-series.md](./owasp-cheat-sheet-series.md#finding--fix-quick-lookup) - OWASP Cheat Sheet Series: remediation reference for each finding type
- [README.md](README.md) - Web Application Security section index
- [owasp-top-10.md](owasp-top-10.md) - the risk classes this methodology tests for
- [labs/secure-api/README.md](labs/secure-api/README.md) - vulnerable vs fixed API lab with CI evidence
- [api-threat-modeling.md](api-threat-modeling.md) - API threat modeling
- [api-authorization.md](api-authorization.md) - API authorization
- [oauth-oidc-implementation.md](oauth-oidc-implementation.md) - OAuth 2.0 & OIDC implementation
- [session-and-token-lifecycle.md](session-and-token-lifecycle.md) - Session & token lifecycle
- [rate-limiting-and-resource-exhaustion.md](rate-limiting-and-resource-exhaustion.md) - Rate limiting & resource exhaustion
- [file-upload-and-parser-boundaries.md](file-upload-and-parser-boundaries.md) - File upload & parser boundaries
- [secure-error-handling.md](secure-error-handling.md) - Secure error handling
- [webhooks-graphql-and-grpc.md](webhooks-graphql-and-grpc.md) - Webhooks, GraphQL & gRPC
- [../OSINT/scripts/Domain_IP_Recon.md](../OSINT/scripts/Domain_IP_Recon.md) - recon that feeds Phase 1
- [../IncidentResponse/SIEM/README.md](../IncidentResponse/SIEM/README.md) - the defensive/detection side
- [sqlmap: SQL Injection Assessment & Defensive Validation](./sqlmap-guide.md): authorized checks for SQL injection findings

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
