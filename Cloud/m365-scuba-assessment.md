# ☁️ Microsoft 365 & Entra Configuration Assessment With CISA ScubaGear

_Last reviewed: 2026-11-20 (upstream documentation and visual review; no tenant accessed)_

> [!CAUTION]
> Obtain written permission from an authorized Microsoft 365 tenant
> administrator. Administrative configuration and identity settings can contain
> confidential data. Review permission scopes before granting consent; do not
> disable tenant controls or remediate automatically without change approval.

**Prerequisites:** [Azure/Entra security](azure.md) · [Cloud index](README.md) ·
[Cloud identity security](Identity/README.md) ·
[Client findings workflow](../PlayBooks/assessment-findings-lifecycle.md).

## 🎯 Purpose

Run a controlled Microsoft 365 and Entra configuration assessment with CISA's ScubaGear, and report the results clearly.

<a id="what-cisas-project-contributes"></a>
## 📌 What CISA's Project Contributes

[CISA ScubaGear](https://github.com/cisagov/ScubaGear) checks supported Microsoft
365 configurations against
[CISA SCuBA Secure Configuration Baselines](https://www.cisa.gov/resources-tools/services/secure-cloud-business-applications-scuba-project).
It is a *configuration compliance assessment*, not an authenticated
penetration test, full Microsoft Secure Score review, continuous MDR service,
or vulnerability scanner. Review its
[official documentation](https://cisagov.github.io/ScubaGear/) for covered
products and current permissions.

<a id="pre-assessment-record"></a>
## 🗄️ Pre-Assessment Record

![Approved tenant configuration queries pass through OPA baseline evaluation and reporting](../assets/diagrams/scuba-configuration-assessment.svg)

*Figure 1 — Original conceptual summary of [CISA's documented assessment process](https://github.com/cisagov/ScubaGear). Configuration collection, policy evaluation and reporting are distinct stages; no assessment was run here.*

- Tenant ID and approved organization, contact, testing window, administrator
  and documented collection scope.
- Baseline version/date, ScubaGear release and dependencies, PowerShell
  version and account privileges.
- Approved consent scopes and a decision on whether temporary administrative
  privileges are required; do not assume least privilege without verifying
  current requirements.
- Output storage location: configuration reports can disclose tenant
  architecture, policies, users and authentication settings.
- An exception list for intentional deviations and legacy operational
  constraints, including conditional access and break-glass accounts. Emergency
  access account design is covered in
  [Identity lifecycle and privileged access](Identity/identity-lifecycle-and-privileged-access.md);
  Conditional Access policy design in
  [Conditional Access and workload identities](Identity/conditional-access-and-workload-identities.md).

<a id="controlled-assessment-sequence"></a>
## 🛡️ Controlled Assessment Sequence

1. Read the
   [ScubaGear README and current Quick Start](https://github.com/cisagov/ScubaGear)
   in an isolated, patched Windows/PowerShell assessment station. The current
   [execution prerequisites](https://github.com/cisagov/ScubaGear/blob/main/docs/prerequisites/dependencies.md)
   note that a required Microsoft library is tied to PowerShell 5, so ScubaGear
   runs only on Windows; the v2.0.0 module manifest declares
   `PowerShellVersion = '5.1'` and `CompatiblePSEditions = 'Desktop'` (Windows
   PowerShell 5.1). Recheck the dependency page for changes before installing or
   running a release.
2. Verify the publisher, required modules, installation and release sources.
   Avoid piping unreviewed downloaded scripts directly to a shell.
3. Confirm admin approval for Microsoft Graph/PowerShell permissions. Prefer
   a scoped, supervised test account and keep audit logs for its actions.
4. Collect a baseline according to upstream supported commands **after**
   checking the installed version. The guide does not include copied commands
   whose flags might change across releases.
5. Preserve ScubaGear result files, tool version, baseline and collection
   time, tenant context and configuration/exclusion file. Record exactly which
   products were assessed; keep raw exports private and share a redacted summary.
6. Triage each deviation as verified noncompliance, approved exception,
   not applicable or inconclusive. Keep tool errors, omitted products, manual
   checks and exclusions visible rather than treating them as passes. These
   are reviewer dispositions, not guaranteed native result labels.
   Investigate dependencies and licensing
   constraints before recommending enforcement.
7. Recommend change control with rollback, admin/customer sign-off,
   validation of sign-in/availability, and a dated follow-up assessment.

<a id="client-report-fields"></a>
## 🌐 Client Report Fields

![Verify a finding and its scope, document applicability and exceptions, then separately approve changes and retest](../assets/diagrams/scuba-findings-to-controlled-change.svg)

*Figure 2 — Original review workflow for this guide. It distinguishes technical results, risk decisions and approved changes. Preserve the [underlying report artifacts](https://github.com/cisagov/ScubaGear/blob/main/docs/execution/reports.md); a summary CSV alone does not contain all exported evidence.*

| Field | Example expectation |
| --- | --- |
| Scope | Tenant and supported Microsoft 365 services |
| Requirement | SCuBA product and control identifier, baseline revision |
| Actual condition | Configuration or policy observed, scrubbed as needed |
| Risk | Exposure, affected users and operational trade-offs |
| Remediation | Proposed safe setting, prerequisite, change owner |
| Exception | Justification, approval, compensating control, review date |
| Validation | Tool run timestamp, evidence reference and retest outcome |

The [cloud configuration assessment template](../Templates/cloud-configuration-assessment.md) expands these fields into a fill-in report that keeps ScubaGear's Control ID, Requirement, Result and Criticality values and its ActionPlan.csv columns; its [example](../Templates/examples/cloud-configuration-assessment-example.md) uses real baseline controls with labelled, invented results.

**Canonical reference:** [Cloud Configuration Assessment Template](../Templates/cloud-configuration-assessment.md) — this section is a summary.

Link issues to [DefectDojo/finding workflow](../PlayBooks/assessment-findings-lifecycle.md)
using only approved storage and processing arrangements for tenant-wide exports.
Keep the client's data-handling requirements and authorization with the report.

<a id="references-and-limitations"></a>
## ⚠️ References & Limitations

**Visual provenance:** Both static SVG figures are original teaching aids; they do not depict a tested tenant or collected report. Baseline and tool coverage must be checked for the installed release.

- [CISA ScubaGear](https://github.com/cisagov/ScubaGear) (CC0-1.0).
- [CISA SCuBA project](https://www.cisa.gov/resources-tools/services/secure-cloud-business-applications-scuba-project).
- [Microsoft Entra documentation](https://learn.microsoft.com/en-us/entra/).
- [Azure/Entra guide](azure.md) · [Cloud identity security](Identity/README.md) · [Compliance](../Compliance/README.md).

No tenant connection, assessment, remediation or licensing verification was
performed by this documentation change.

## 📎 See Also

- [Azure & Entra ID Security](azure.md)
- [Client Assessment Findings: DefectDojo & Retesting Workflow](../PlayBooks/assessment-findings-lifecycle.md)
- [Identity Lifecycle & Privileged Access](Identity/identity-lifecycle-and-privileged-access.md)
- [Conditional Access & Workload Identities](Identity/conditional-access-and-workload-identities.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
