# ☁️ Example: Microsoft 365 Configuration Assessment

_Last reviewed: 2026-11-29_

> [!NOTE]
> **Synthetic example.** This fills the [cloud configuration assessment template](../cloud-configuration-assessment.md). **No tenant was assessed and ScubaGear was not run.** The control IDs, requirement text and criticalities are copied from the SCuBA baselines shipped with [ScubaGear v2.0.0](https://github.com/cisagov/ScubaGear/tree/v2.0.0/PowerShell/ScubaGear/baselines). The results, details, dispositions, people and dates are invented to show how the template is filled.

## 🗂️ Pre-Assessment Record

| Field | Value |
| --- | --- |
| Tenant reference (`tenant_reference`) | example.test tenant (synthetic; real tenant IDs stay in the private record) |
| Organization (`organization`) | Example Org (synthetic) |
| Authorization reference (`authorization_reference`) | AUTH-EX-2026-002, signed by the tenant's Global Administrator (synthetic) |
| Assessment started (UTC) (`assessment_start_utc`) | 2026-11-29T16:00:00Z |
| Assessment ended (UTC) (`assessment_end_utc`) | 2026-11-29T17:00:00Z |
| Baseline version (`baseline_version`) | SCuBA baselines shipped with ScubaGear v2.0.0 (`aad.md`, `exo.md`) |
| Products assessed (`products_assessed`) | Microsoft Entra ID (aad) and Exchange Online (exo) |
| Account privileges (`account_privileges`) | Read-only assessment account approved for the window; privileges checked against the current ScubaGear permissions documentation before the run (synthetic) |
| Output storage (`output_location`) | Encrypted assessment workstation folder, copied to the restricted client share (synthetic) |

## 🧰 Tool & Output Record

| Field | Value |
| --- | --- |
| Tool release (`tool_release`) | ScubaGear v2.0.0 |
| Run time (UTC) (`run_utc`) | 2026-11-29T16:10:00Z |
| Output folder (`output_folder`) | Time-stamped run folder created by ScubaGear (name recorded in the private record) |
| Result files kept (`results_files`) | BaselineReports.html, IndividualReports/, ScubaResults_{UUID}.json, ScubaResults.csv, ActionPlan.csv |
| Exceptions or configuration file (`exceptions_file`) | None used for this run |

## 📋 Control Results

| Control ID | Requirement | Result | Criticality | Details |
| --- | --- | --- | --- | --- |
| MS.AAD.1.1v1 | Legacy authentication SHALL be blocked. | Pass | Shall | Illustrative: a conditional access policy blocks legacy authentication for all users |
| MS.AAD.3.7v1 | Managed devices SHOULD be required for authentication. | Warning | Should | Illustrative: no conditional access policy requires a compliant or hybrid-joined device |
| MS.AAD.3.1v1 | Phishing-resistant MFA SHALL be enforced for all users. | Fail | Shall | Illustrative: policy excludes a pilot group still on app-based MFA |
| MS.AAD.7.1v1 | A minimum of two users and a maximum of eight users SHALL be provisioned with the Global Administrator role. | Error | Shall | Illustrative: role assignment data could not be read during the run |
| MS.EXO.4.1v1 | A DMARC policy SHALL be published for every second-level domain. | Fail | Shall | Illustrative: no DMARC record found for one accepted domain |

## 🧮 Reviewer Triage

| Control ID | Disposition | Reviewer Note | Evidence Ref |
| --- | --- | --- | --- |
| MS.AAD.3.7v1 | verified noncompliance | Confirmed in the admin portal that no conditional access policy grants access only to compliant or hybrid-joined devices | Screenshot SC-EX-001 (synthetic) |
| MS.AAD.3.1v1 | approved exception | Pilot group exempt until FIDO2 keys are issued; compensating sign-in risk policy in place; review 2027-01-31 | Exception record EXC-EX-001 (synthetic) |
| MS.AAD.7.1v1 | inconclusive | Tool error, not a pass: rerun after the assessment account's directory read permission is confirmed | Run log excerpt LOG-EX-001 (synthetic) |
| MS.EXO.4.1v1 | verified noncompliance | DNS lookup during the window confirmed no DMARC record for the domain | DNS query record DNS-EX-001 (synthetic) |

## 🛠️ Action Plan

| Control ID | Non-Compliance Reason | Remediation Completion Date | Justification | Owner |
| --- | --- | --- | --- | --- |
| MS.AAD.3.1v1 | Pilot group not yet issued phishing-resistant authenticators | 2027-01-31 | Approved exception EXC-EX-001 with compensating control | Identity Admin H (synthetic) |
| MS.EXO.4.1v1 | DMARC record never published for one accepted domain | Not scheduled | Owner to agree a date at the next change board | Messaging Admin J (synthetic) |

## Related Files

- [../cloud-configuration-assessment.md](../cloud-configuration-assessment.md) - the template this example fills
- [remediation-tracker-example.md](./remediation-tracker-example.md) - remediation tracker format
- [../README.md](../README.md) - Templates index

---

[⬅️ Templates index](../README.md) | [Master Index](../../README.md) | [🎯 Role Navigation](../../START_HERE.md) | [Legal Notice](../../LEGAL.md)
