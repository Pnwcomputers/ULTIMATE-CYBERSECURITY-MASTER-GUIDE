<a id="identity-detections-for-entra-id-aws--google-cloud"></a>

# 🪪 Identity Detections For Entra ID, AWS & Google Cloud

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../../README.md) · [Start Here](../../../START_HERE.md) · [Documentation Index](../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Sigma identity detections checked against synthetic events**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../README.md)*

![Section](https://img.shields.io/badge/Section-Cloud-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-28 (44 of 44 cases passed in CI run 46223278498; synthetic events only)_

> [!IMPORTANT]
> **Scope & safety:** these rules were checked with sigma-cli, converted with pinned pySigma backends, and the converted sqlite queries were run with Python's `sqlite3` against **synthetic, illustrative events**. No Microsoft, AWS or Google tenant or account was queried, and no SIEM ran the Splunk or Loki queries. The events use reserved or documentation values for addresses and accounts: RFC 5737 addresses, `example.test` email domains, the AWS documentation account `111122223333` and AWS's documented example principal ID. Other names, such as the GitHub owner `example-org`, the GCP project `example-project` and the all-zero-prefix Entra object IDs, are made up but are not formally reserved. A pass here does not show that a provider emits these exact records in your environment. Read each rule against your own log schema before deploying it.

**Prerequisites:** [Cloud security index](../../README.md) · [Detection Engineering index](../../../IncidentResponse/DetectionEngineering/README.md) · [Rule conversion & field mapping](../../../IncidentResponse/DetectionEngineering/rule-conversion-and-field-mapping.md) · Python 3.12 for a local run.

<a id="purpose"></a>
## 🎯 Purpose

These rules are starting detections for high-value identity changes and sign-ins in Microsoft Entra ID, AWS CloudTrail and Google Cloud audit logs. Each one has golden conversion output for three backends, synthetic events that should and should not match, and a CI job that reruns all of it with exact tool pins.

<a id="function"></a>
## ⚙️ Function

[`run_detections.py`](./run_detections.py) reads [`manifest.json`](./manifest.json) and runs these cases:

1. `sigma check --fail-on-error --fail-on-issues` on every rule. Without both flags sigma-cli exits 0 even when it reports issues; the `documented-check-default-passes-on-issues` case records that behavior.
2. `sigma convert` for each rule and each target (`splunk`, `sqlite`, `loki`). The output must equal the committed file under `goldens/<target>/`.
3. For sqlite, the query sigma produced in that same run is loaded into an in-memory `sqlite3` table built from the rule's events. The rows it returns must be exactly the events marked `match`.
4. Negative cases: three malformed rules that `sigma check` must reject, and three conversions that must be refused. Those are splunk with no pipeline, a placeholder rule with no placeholder pipeline, and a Splunk-only pipeline used with sqlite.

It writes an evidence manifest with the tool versions, the `pip freeze` list, the SHA-256 of every input, and expected against observed output for each case. It exits non-zero on any mismatch.

<a id="goal"></a>
## 🏆 Goal

Give reviewers a reproducible record of what each rule converts to, plus a small regression net. A changed backend, pipeline or rule shows up as a golden diff instead of a silent change in a deployed query.

<a id="when-to-use"></a>
## 📋 When To Use

- Adapt one of these rules for a SIEM that a supported pySigma backend targets.
- Change a rule and confirm that its conversions and the synthetic match set still behave as expected.
- Upgrade sigma-cli, pySigma or a backend and review exactly how the generated queries change.

## 📑 Table Of Contents

- [Rules](#-rules)
- [Layout](#️-layout)
- [Run In CI](#-run-in-ci)
- [Run Locally](#-run-locally)
- [Expected Results](#-expected-results)
- [Observed CI Evidence](#-observed-ci-evidence)
- [Evidence Interpretation](#-evidence-interpretation)
- [Limitations](#️-limitations)
- [See Also](#-see-also)

<a id="rules"></a>
## 📏 Rules

| Rule file | Data source & fields | ATT&CK | Prerequisites (per provider docs) |
| --- | --- | --- | --- |
| `rules/azure/azure_auditlogs_consent_to_application.yml` | Entra audit log (`AuditLogs` table), `Category` ApplicationManagement, `ActivityDisplayName` "Consent to application" | T1528 | Audit logs are kept 7 days (Free) or 30 days (P1/P2). Send them to a Log Analytics workspace with diagnostic settings, which needs at least Security Administrator |
| `rules/azure/azure_auditlogs_service_principal_credentials_added.yml` | `AuditLogs`, "Add service principal credentials" or "Update application - Certificates and secrets management" | T1098.001 | Same as above |
| `rules/azure/azure_auditlogs_privileged_role_member_added.yml` | `AuditLogs`, `Category` RoleManagement, "Add member to role" or "Add eligible member to role" | T1098.003 | Same as above. Exact match on the two Core Directory activity names only: the PIM activity names (for example "Add eligible member to role in PIM completed (permanent)" or "Add member to role outside of PIM (permanent)") and "Add scoped member to role" are not matched; see Limitations |
| `rules/azure/azure_signinlogs_emergency_access_account_sign_in.yml` | Entra interactive sign-in log (`SigninLogs` table), `UserId` in the `entra_emergency_access_user_ids` placeholder | T1078.004 | Sign-in logs are kept 7 days (Free) or 30 days (P1/P2). `SigninLogs` holds interactive sign-ins only; non-interactive, service principal and managed identity sign-ins are separate tables |
| `rules/aws/aws_cloudtrail_root_console_login.yml` | CloudTrail, `eventSource` signin.amazonaws.com, `eventName` ConsoleLogin, `userIdentity.type` Root | T1078.004 | Event history keeps 90 days of management events per Region. For alerting, review a configured trail or CloudTrail Lake for eligible existing customers; see [logging coverage](../../README.md#logging-defaults-and-coverage) and verify alert delivery. Root sign-ins are recorded in us-east-1, us-east-2 or us-west-2 |
| `rules/aws/aws_cloudtrail_create_access_key_for_other_user.yml` | CloudTrail, `iam.amazonaws.com` CreateAccessKey, `userIdentity.userName` compared with `requestParameters.userName` (`fieldref`) | T1098.001 | A trail that records IAM management events. All IAM and STS actions are logged by CloudTrail |
| `rules/aws/aws_cloudtrail_assume_role_web_identity_unexpected_subject.yml` | CloudTrail, `sts.amazonaws.com` AssumeRoleWithWebIdentity, `responseElements.provider` and `responseElements.subjectFromWebIdentityToken` against the `aws_github_oidc_allowed_subjects` placeholder | T1078.004 | Trail in the account that owns the role; the event is logged there for the web-identity caller |
| `rules/gcp/gcp_audit_service_account_key_created.yml` | Cloud Audit Logs Admin Activity, `protoPayload.serviceName` iam.googleapis.com, `protoPayload.methodName` CreateServiceAccountKey or UploadServiceAccountKey | T1098.001 | Admin Activity logs are always written and kept 400 days in `_Required`; route them to your SIEM with a sink |
| `rules/gcp/gcp_audit_resource_manager_set_iam_policy.yml` | Admin Activity, `protoPayload.serviceName` cloudresourcemanager.googleapis.com, `protoPayload.methodName` ending in `setIamPolicy` | T1098.003 | Same as above |

The rule references cite the Microsoft Learn, AWS and Google Cloud pages these field names and activity names come from, plus the ATT&CK technique page. ATT&CK IDs were checked against Enterprise ATT&CK v20.1.

### Field Naming

- **Entra ID:** column names from the Azure Monitor `AuditLogs` and `SigninLogs` table references (`Category`, `ActivityDisplayName`, `UserId`). SigmaHQ's Azure rules mix in other spellings such as `properties.message`, `operationName` and `OperationName`. Map these fields to whatever your collector writes.
- **AWS:** native CloudTrail JSON paths, as SigmaHQ's CloudTrail rules use them.
- **Google Cloud:** native `LogEntry` paths (`protoPayload.methodName`). SigmaHQ's GCP rules mostly use `gcp.audit.method_name` instead, which is a collector field name, so a pipeline must map one form to the other.
- No Sigma validator checks cloud field names. A misspelled field passes `sigma check`, so field names have to be checked against the provider documentation.

### Placeholders

Two rules use Sigma placeholders (`|expand`). [`pipelines/identity_placeholders_example.yml`](./pipelines/identity_placeholders_example.yml) fills them with example values: `00000000-0000-0000-0000-0000000000b1` and `…b2` for the emergency access accounts, and `repo:example-org/example-repo:…` for the allowed GitHub subjects. Replace these with your own values. Conversion without the pipeline fails on purpose; see the `negative-convert-unhandled-placeholder` case.

[`pipelines/splunk_identity_index_example.yml`](./pipelines/splunk_identity_index_example.yml) adds placeholder `index=` conditions per logsource. It declares `allowed_backends: [splunk]`. The index names are not real Splunk add-on defaults.

<a id="layout"></a>
## 🗂️ Layout

| Path | Content |
| --- | --- |
| `rules/<provider>/` | Nine Sigma rules, `status: experimental` |
| `pipelines/` | Placeholder values and Splunk index scoping, both examples |
| `goldens/<target>/<rule>.txt` | Exact `sigma convert` output from the pinned tools |
| `events/<rule>.jsonl` | Synthetic, illustrative events. Each line is `{fixture_id, expect, description, event}` with `expect` set to `match` or `no-match` |
| `fixtures/malformed/` | Three rules that `sigma check` must reject |
| `manifest.json` | Pins, targets, negative cases and the SHA-256 table |
| `run_detections.py` | Stdlib runner; `--update-goldens` regenerates goldens and hashes from real tool output |
| `requirements-identity-detections.txt` | Exact `==` pins |
| `evidence/ci-run-<id>.json` | Evidence downloaded from a CI run, named by run ID |

<a id="run-in-ci"></a>
## 🤖 Run In CI

[`.github/workflows/identity-detections.yml`](../../../.github/workflows/identity-detections.yml) runs on pull requests and pushes that touch this folder, the test module or the workflow. It also accepts `workflow_dispatch`. Its push trigger has no branch filter, like `guide-tests.yml`, so a feature branch gets a run before it has a pull request. The job takes these steps on `ubuntu-24.04` with Python 3.12:

1. Run [`tools/tests/test_identity_detections.py`](../../../tools/tests/test_identity_detections.py) with `PNWC_IDENTITY_PRODUCING_EVIDENCE=1`, which skips only the stale-evidence check.
2. Install the pinned packages and record `pip freeze`.
3. Run `run_detections.py --require-complete`, then upload `identity-detections-evidence.json` as the artifact `identity-detections-evidence-<run id>`.

`guide-tests.yml` runs the same test module without the skip, so evidence that no longer matches the committed inputs fails there.

<a id="run-locally"></a>
## 💻 Run Locally

```bash
python3 -m venv .venv-identity
. .venv-identity/bin/activate
python -m pip install -r Cloud/Identity/detections/requirements-identity-detections.txt
python -B Cloud/Identity/detections/run_detections.py --require-complete \
  --evidence /tmp/identity-detections-evidence.json
python -B -m unittest tools/tests/test_identity_detections.py -v
```

A local run writes `evidence_origin: local-observed`. Only CI output (`ci-observed`) is committed. After changing a rule or pipeline, run `run_detections.py --update-goldens` and review the golden diff before committing it.

<a id="expected-results"></a>
## 📊 Expected Results

`manifest.json` defines 44 cases: 1 rule check, 27 conversions (9 rules × 3 targets), 9 sqlite evaluations and 7 negative or documented-behavior cases. Each rule has at least one `match` event and one near-miss `no-match` event.

<a id="observed-ci-evidence"></a>
## 🧾 Observed CI Evidence

Evidence: [`evidence/ci-run-46223278498.json`](./evidence/ci-run-46223278498.json), downloaded from the `identity-detections-evidence-46223278498` artifact of [CI run 46223278498](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46223278498) (commit `3970677`).

- **Runner:** Python 3.12.16 with SQLite 3.45.1 on `Linux-7.0.0-1020-azure-x86_64-with-glibc2.39`.
- **Packages:** sigma-cli 4.0.1, pySigma 2.1.2, pysigma-backend-splunk 3.0.1, pySigma-backend-loki 0.16.0 and pySigma-backend-sqlite 2.1.1. The full `pip freeze` list is in the evidence file.
- **Summary:** 44 of 44 cases passed, with input hashes and package pins matching the manifest.

| Case | Kind | Observed output | Observed |
| --- | --- | --- | --- |
| `check-rules` | check | rc 0 | observed pass |
| `convert-splunk-aws_cloudtrail_assume_role_web_identity_unexpected_subject` | convert | rc 0, equals golden | observed pass |
| `convert-sqlite-aws_cloudtrail_assume_role_web_identity_unexpected_subject` | convert | rc 0, equals golden | observed pass |
| `convert-loki-aws_cloudtrail_assume_role_web_identity_unexpected_subject` | convert | rc 0, equals golden | observed pass |
| `sqlite-eval-aws_cloudtrail_assume_role_web_identity_unexpected_subject` | sqlite-eval | matched `webid-positive-other-repo`, `webid-positive-other-branch` | observed pass |
| `convert-splunk-aws_cloudtrail_create_access_key_for_other_user` | convert | rc 0, equals golden | observed pass |
| `convert-sqlite-aws_cloudtrail_create_access_key_for_other_user` | convert | rc 0, equals golden | observed pass |
| `convert-loki-aws_cloudtrail_create_access_key_for_other_user` | convert | rc 0, equals golden | observed pass |
| `sqlite-eval-aws_cloudtrail_create_access_key_for_other_user` | sqlite-eval | matched `accesskey-positive-other-user`, `accesskey-positive-role-session` | observed pass |
| `convert-splunk-aws_cloudtrail_root_console_login` | convert | rc 0, equals golden | observed pass |
| `convert-sqlite-aws_cloudtrail_root_console_login` | convert | rc 0, equals golden | observed pass |
| `convert-loki-aws_cloudtrail_root_console_login` | convert | rc 0, equals golden | observed pass |
| `sqlite-eval-aws_cloudtrail_root_console_login` | sqlite-eval | matched `root-login-positive-success`, `root-login-positive-failure` | observed pass |
| `convert-splunk-azure_auditlogs_consent_to_application` | convert | rc 0, equals golden | observed pass |
| `convert-sqlite-azure_auditlogs_consent_to_application` | convert | rc 0, equals golden | observed pass |
| `convert-loki-azure_auditlogs_consent_to_application` | convert | rc 0, equals golden | observed pass |
| `sqlite-eval-azure_auditlogs_consent_to_application` | sqlite-eval | matched `consent-positive`, `consent-positive-case-variant` | observed pass |
| `convert-splunk-azure_auditlogs_privileged_role_member_added` | convert | rc 0, equals golden | observed pass |
| `convert-sqlite-azure_auditlogs_privileged_role_member_added` | convert | rc 0, equals golden | observed pass |
| `convert-loki-azure_auditlogs_privileged_role_member_added` | convert | rc 0, equals golden | observed pass |
| `sqlite-eval-azure_auditlogs_privileged_role_member_added` | sqlite-eval | matched `role-positive-active`, `role-positive-eligible` | observed pass |
| `convert-splunk-azure_auditlogs_service_principal_credentials_added` | convert | rc 0, equals golden | observed pass |
| `convert-sqlite-azure_auditlogs_service_principal_credentials_added` | convert | rc 0, equals golden | observed pass |
| `convert-loki-azure_auditlogs_service_principal_credentials_added` | convert | rc 0, equals golden | observed pass |
| `sqlite-eval-azure_auditlogs_service_principal_credentials_added` | sqlite-eval | matched `spcred-positive-sp`, `spcred-positive-app-secret` | observed pass |
| `convert-splunk-azure_signinlogs_emergency_access_account_sign_in` | convert | rc 0, equals golden | observed pass |
| `convert-sqlite-azure_signinlogs_emergency_access_account_sign_in` | convert | rc 0, equals golden | observed pass |
| `convert-loki-azure_signinlogs_emergency_access_account_sign_in` | convert | rc 0, equals golden | observed pass |
| `sqlite-eval-azure_signinlogs_emergency_access_account_sign_in` | sqlite-eval | matched `breakglass-positive`, `breakglass-positive-second` | observed pass |
| `convert-splunk-gcp_audit_resource_manager_set_iam_policy` | convert | rc 0, equals golden | observed pass |
| `convert-sqlite-gcp_audit_resource_manager_set_iam_policy` | convert | rc 0, equals golden | observed pass |
| `convert-loki-gcp_audit_resource_manager_set_iam_policy` | convert | rc 0, equals golden | observed pass |
| `sqlite-eval-gcp_audit_resource_manager_set_iam_policy` | sqlite-eval | matched `setiam-positive-project`, `setiam-positive-folder` | observed pass |
| `convert-splunk-gcp_audit_service_account_key_created` | convert | rc 0, equals golden | observed pass |
| `convert-sqlite-gcp_audit_service_account_key_created` | convert | rc 0, equals golden | observed pass |
| `convert-loki-gcp_audit_service_account_key_created` | convert | rc 0, equals golden | observed pass |
| `sqlite-eval-gcp_audit_service_account_key_created` | sqlite-eval | matched `sakey-positive-create`, `sakey-positive-upload` | observed pass |
| `negative-check-dangling-condition` | negative | rc 1 | observed pass |
| `negative-check-invalid-attack-tag` | negative | rc 1 | observed pass |
| `negative-check-unused-selection` | negative | rc 1 | observed pass |
| `documented-check-default-passes-on-issues` | negative | rc 0 | observed pass |
| `negative-convert-splunk-without-pipeline` | negative | rc 2 | observed pass |
| `negative-convert-unhandled-placeholder` | negative | rc 1 | observed pass |
| `negative-convert-pipeline-wrong-backend` | negative | rc 2 | observed pass |

<a id="evidence-interpretation"></a>
## 🔍 Evidence Interpretation

For the distinction between fixture evidence and a verified live deployment, read the existing [detection evidence and verification gates](../../../IncidentResponse/SIEM/detection-content-validation.md#detection-evidence--validation-boundaries) and its [text-based repeatable test and promotion workflow](../../../IncidentResponse/SIEM/detection-content-validation.md#repeatable-test-and-promotion-workflow). The checks below are fixture and conversion evidence only.

- A `convert` pass means the pinned backend produced exactly the golden text. It does not mean the query is correct for your data or runs in your SIEM.
- A `sqlite-eval` pass means the stdlib `sqlite3` engine, running the query sigma generated in that run, returned exactly the events marked `match`. The events are illustrative: they contain only the fields the rule needs plus some context, and they are not captured provider records.
- A `negative` pass means sigma-cli failed (or, for the documented case, succeeded) with the expected exit code and message.
- `summary.input_hashes_match` and `summary.package_pins_match` confirm that the inputs and the installed tool versions matched the manifest.

<a id="limitations"></a>
## ⚠️ Limitations

- **No KQL or Elastic output.** pysigma-backend-kusto 1.0.1 and pysigma-backend-elasticsearch 2.1.1 require pySigma below 2.0, so this pin set cannot install them. Sentinel and Elastic users must translate by hand.
- **Loki output is not deployable as written.** pySigma-backend-loki 0.16.0 hard-codes `{job="logstash"} | json` for `product: azure` and `{job=~".+"} | logfmt` for everything else. CloudTrail and Cloud Audit Logs are JSON, so the AWS and GCP Loki goldens record the backend's behavior rather than a working query.
- **Splunk `fieldref`** becomes `| where NOT 'userIdentity.userName'='requestParameters.userName'`. In sqlite the generated `COALESCE` makes a missing user name match. Splunk's null handling in `where` was not tested, because no Splunk instance ran the queries.
- **Case sensitivity.** Sigma matching is case-insensitive. The sqlite target uses `collate_nocase=true` to keep that, and the `consent-positive-case-variant` event exercises it. Splunk and Loki case behavior was not executed.
- **Field and value coverage.** No validator checks cloud field names. `Result` and `LoggedByService` values for Entra audit records, and the `responseElements.accessKey` shape for CreateAccessKey, were not confirmed in provider docs, so the rules do not use them. The exact `protoPayload.methodName` text for project-level `setIamPolicy` in real logs was not confirmed. The Resource Manager audit logging page lists `cloudresourcemanager.<version>.{projects,folders,organizations}.setIamPolicy` for v1, v1beta1, v2, v2beta1 and v3; the rule uses a case-insensitive `endswith` to cover all of them and any `SetIamPolicy` spelling.
- **Known coverage gaps (rule logic, not tested against real logs).**
  - *Directory role member added* matches only "Add member to role" and "Add eligible member to role". The Microsoft Entra audit activity reference also lists RoleManagement activities such as "Add eligible member to role in PIM completed (permanent)", "Add eligible member to role in PIM completed (timebound)", "Add member to role in PIM completed (permanent)", "Add member to role outside of PIM (permanent)", "Add member to role completed (PIM activation)" and "Add scoped member to role", and the rule does not match any of them. Whether a PIM assignment also writes one of the two Core Directory activities was not confirmed. Add the PIM names you need, or switch to `startswith`, before relying on this rule in a PIM tenant.
  - *Emergency access account sign-in* reads `SigninLogs` only. Microsoft's guidance is to monitor sign-in **and** audit activity for these accounts, and non-interactive sign-ins go to a separate table.
  - *CreateAccessKey for a different user* matches every call made from a role session, because role sessions have no `userIdentity.userName`. In accounts where administrators work through IAM Identity Center or assumed roles, it fires on every key creation. The cited SigmaHQ rule compares `userIdentity.arn` with `responseElements.accessKey.userName` instead.
  - *AssumeRoleWithWebIdentity from an unexpected subject* needs `responseElements.provider` (shown in AWS's example of a successful call). No AWS example of a refused AssumeRoleWithWebIdentity was checked, so attempts the trust policy denied may carry no `responseElements` and go unmatched. Pair the rule with an `errorCode` search if failed attempts matter.
- **Pins.** Packages are pinned by version, not by hash, and transitive dependencies are recorded in the evidence but not pinned. `pySigma-validators-sigmahq` is left out on purpose, because version 0.30.0 downloads taxonomy data from GitHub at runtime.

<a id="see-also"></a>
## 📎 See Also

- [Azure & Entra ID security](../../azure.md): role planes, consent attacks and logging coverage
- [AWS security](../../aws.md#hardening--detection): IAM hardening and detection
- [GCP security](../../gcp.md): IAM, service accounts and audit coverage
- [Unauthorized access playbook](../../../PlayBooks/unauth_access.md): identity incident response steps
- [Wazuh + Suricata canary lab](../../../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md): the engine-verified lab this layout follows
- **Related reading:** [Cloud identity incident response](../identity-incident-response.md)
- **Section index:** [Cloud Identity Security](../README.md)
- [Splunk SIEM Deployment Guide](../../../IncidentResponse/SIEM/splunk.md): setting up a server to try the Splunk queries

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /section-footer -->
