# 📒 Identity Log Sources

_Last reviewed: 2026-11-28 (provider documentation only; no log was exported or queried from any real tenant, account or organization)_

**Prerequisites:** [Cloud identity index](README.md) · [Log aggregation](../../IncidentResponse/log_agg.md)

## 🎯 Purpose

One comparison of the identity logs that Microsoft Entra ID, AWS and Google Cloud / Workspace produce: which events matter, which fields identify the actor and session, how long each provider keeps them by default, and what licence or setting is needed first.

## ⚙️ Function

Gives a cross-provider summary table, then per-provider details with the exact table names, event names and field paths from each provider's reference documentation, and links to the [identity detections](detections/README.md) that use them.

## 🏆 Goal

Make sure the evidence an identity investigation needs is being collected and retained **before** the incident.

## 📋 When To Use

- Planning SIEM ingestion and retention for identity providers
- Writing or porting an identity detection and checking field names
- Starting an investigation and working out how far back the logs go

## 📊 Cross-Provider Comparison

![Three stages for identity telemetry: identify the expected provider event, configure collection, and read the matching event back at the destination.](../../assets/diagrams/identity-logs-coverage-readback.svg)

*Conceptual workflow.* A source setting is not a verified evidence path: select the expected event, route the required category to an approved destination, check access, and read it back by identifier and time. A provider retention setting does not prove your SIEM received the event. In an approved test environment, compare a known, benign event with its destination record: preserve source and reception timestamps, verify identifiers rather than joining on usernames alone, and record any lag or missing fields. Microsoft Entra [diagnostic settings](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-stream-logs-to-event-hub), AWS [CloudTrail trails](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-trails.html), and Google Cloud [log sinks](https://docs.cloud.google.com/logging/docs/routing/overview) are different mechanisms, not interchangeable retention settings. For a local-only example of the consumer side, start with [CLI Programming & Automation](../../Data-Engineering/CLI-Programming/README.md).

| | Microsoft Entra ID | AWS | Google Cloud / Workspace |
| --- | --- | --- | --- |
| Sign-in events | `SigninLogs` (interactive), `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs` | CloudTrail `ConsoleLogin` (`signin.amazonaws.com`); IAM Identity Center `CredentialChallenge`, `CredentialVerification`, `UserAuthentication` | Workspace login audit (`applicationName` "login"): `login_success`, `login_failure`, `suspicious_login` and others |
| Directory / IAM changes | `AuditLogs` (`ActivityDisplayName`, `Category`) | CloudTrail management events, `eventName` = API action (`CreateAccessKey`, `AttachUserPolicy`) | Cloud Audit Logs Admin Activity (`protoPayload.methodName`) |
| Actor fields | `UserPrincipalName`, `UserId`, `InitiatedBy` | `userIdentity.type`, `userIdentity.arn`, `userIdentity.onBehalfOf` (Identity Center) | `authenticationInfo.principalEmail`, `serviceAccountDelegationInfo` |
| Source fields | `IPAddress`, `AutonomousSystemNumber`, `UserAgent` | `sourceIPAddress`, `userAgent` | `requestMetadata.callerIp`, `callerSuppliedUserAgent` |
| Default retention | Free 7 days; P1/P2 30 days (audit and sign-in) | Event history: 90 days of management events per Region | `_Required` bucket 400 days (Admin Activity, System Event); `_Default` 30 days; Workspace audit 6 months |
| Prerequisite to keep more | Diagnostic settings to Log Analytics, storage or event hub | A trail, or CloudTrail Lake event data store for eligible existing customers | Log sinks / bucket retention; Workspace export |

## 🟦 Microsoft Entra ID

**Sign-in logs.** There are four types: interactive user, non-interactive user, service principal and managed identity. The legacy sign-in experience shows only interactive user sign-ins, and entries are system generated and can't be changed or deleted ([sign-in logs](https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-ins)). Log Analytics tables: [`SigninLogs`](https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs), [`AADNonInteractiveUserSignInLogs`](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs), [`AADServicePrincipalSignInLogs`](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs), [`AADManagedIdentitySignInLogs`](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs).

Key sign-in columns:

- Result: `ResultType` ("0 indicates success"), `ResultDescription`
- Policy: `ConditionalAccessStatus` (success, failure, notApplied), `ConditionalAccessPolicies`, `AuthenticationRequirement`
- Method: `AuthenticationDetails`, `AuthenticationMethodsUsed`, `AuthenticationProtocol` (none, oAuth2, ropc, wsFederation, saml20, deviceCode)
- Session and token: `SessionId`, `UniqueTokenIdentifier`, `IncomingTokenType`, `OriginalTransferMethod`, `TokenProtectionStatusDetails`
- Client: `AppDisplayName`, `AppId`, `ClientAppUsed`, `UserAgent`, `IPAddress`, `AutonomousSystemNumber`
- Risk: `RiskLevelDuringSignIn`, `RiskState`, `RiskEventTypes_V2` (risk detail returns "hidden" for non-P2 tenants). `MfaDetail` and `RiskEventTypes` are marked deprecated.
- Workload tables add `ServicePrincipalId`, `ServicePrincipalName`, `ServicePrincipalCredentialKeyId`, `ServicePrincipalCredentialThumbprint`, `ClientCredentialType` and `FederatedCredentialId`.

**Audit logs.** [`AuditLogs`](https://learn.microsoft.com/azure/azure-monitor/reference/tables/auditlogs) columns: `ActivityDisplayName`, `Category`, `InitiatedBy`, `TargetResources`, `AdditionalDetails`, `LoggedByService`, `Result`, `CorrelationId`, `OperationName`. Activity names used across this section ([audit activity reference](https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities)):

| Category | Activities |
| --- | --- |
| ApplicationManagement | "Consent to application", "Add service principal credentials", "Add delegated permission grant", "Add app role assignment to service principal", "Add owner to application", "Update application - Certificates and secrets management" |
| RoleManagement | "Add member to role", "Add eligible member to role", plus PIM activation activities such as "Add member to role completed (PIM activation)" |
| Policy | "Add Conditional Access policy", "Update Conditional Access policy", "Delete Conditional Access policy", "Add named location", "Update security defaults" |
| DirectoryManagement | "Set federation settings on domain", "Set domain authentication", "Add unverified domain" |

**Risk.** [`AADUserRiskEvents`](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aaduserriskevents): `RiskEventType`, `RiskLevel`, `RiskState`, `RiskDetail`, `DetectionTimingType`, `IpAddress`, `Source`, `TokenIssuerType`.

**Retention and licensing** ([data retention](https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention)): audit and sign-in logs 7 days on Free, 30 days on P1/P2. Risky sign-ins 7 / 30 / 90 days (Free / P1 / P2). Microsoft Graph activity logs need P1/P2 and are not retained at all unless sent to storage or analytics. Upgrading a licence isn't retroactive. Entra logs are separate from the Microsoft 365 Unified Audit Log, whose retention is managed in Purview. Configuring [diagnostic settings](https://learn.microsoft.com/entra/identity/monitoring-health/howto-integrate-activity-logs-with-azure-monitor-logs) needs at least the Security Administrator role.

## 🟧 AWS

**CloudTrail event history** is an "immutable record of the past 90 days of management events in an AWS Region", per Region and per account, free to view, and excludes data, Insights and network activity events. For alerting and longer retention, review a trail or a CloudTrail Lake event data store for eligible existing customers ([event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)). AWS [closed CloudTrail Lake to new customers on May 31, 2026](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-lake-service-availability-change.html); trails remain supported.

**Console sign-in** ([sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)):

- `eventSource` `signin.amazonaws.com`, `eventName` `ConsoleLogin`, `eventType` `AwsConsoleSignIn`
- `responseElements.ConsoleLogin` `Success` or `Failure`; `errorMessage` "Failed authentication"
- `additionalEventData.MFAUsed` (Yes/No), `MFAIdentifier`, `LoginTo`
- `userIdentity.type` `Root`, `IAMUser` or `AssumedRole`
- Root sign-ins are recorded in us-east-1, us-east-2 or us-west-2; check all three. `CheckMfa` carries `additionalEventData.MfaType`; federated console sign-in also emits `GetSigninToken`.

**IAM and STS** ([IAM CloudTrail integration](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)): "All IAM and AWS STS actions are logged". An incorrect user name at sign-in is masked as `HIDDEN_DUE_TO_SECURITY_REASONS`. `AssumeRoleWithSAML` records `userIdentity.type` `SAMLUser`; `AssumeRoleWithWebIdentity` records `WebIdentityUser` with `responseElements.subjectFromWebIdentityToken`, `audience` and `provider`. Requests to the STS global endpoint log to us-east-1. Denied STS requests in the target account for cross-account assumptions are **not** logged there. Use `sts:SourceIdentity` and `sts:RoleSessionName` to keep human attribution through role chains.

**IAM Identity Center** ([sign-in events](https://docs.aws.amazon.com/singlesignon/latest/userguide/understanding-sign-in-events.html), [CloudTrail](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html)): `CredentialChallenge`, `CredentialVerification` and `UserAuthentication` with `CredentialType` (PASSWORD, TOTP, WEBAUTHN, EXTERNAL_IDP, RESYNC_TOTP, EMAIL_OTP). A failed sign-in produces no `UserAuthentication` event. Administration events come from `sso.amazonaws.com` (`CreateAccountAssignment`, `PutInlinePolicyToPermissionSet`, `AttachManagedPolicyToPermissionSet`, `ProvisionPermissionSet`) and `identitystore.amazonaws.com` (`CreateUser`, `CreateGroupMembership`). Portal events (`Federate`, `GetRoleCredentials`, `ListAccounts`) are on `sso.amazonaws.com`. `userIdentity.onBehalfOf` carries the Identity Center `userId` and `identityStoreArn`.

## 🟩 Google Cloud & Workspace

**Cloud Audit Logs** ([overview](https://docs.cloud.google.com/logging/docs/audit)):

- Admin Activity and System Event logs are "always written; you can't configure, exclude, or disable them".
- Data Access logs are disabled by default except for BigQuery, and enabling them may incur charges. The IAM get and list service-account-key methods are Data Access (`ADMIN_READ`), so key enumeration is not visible unless Data Access logs are on.
- Policy Denied logs are generated by default and charged; they can be excluded but not disabled.
- Retention: `_Required` 400 days, not configurable; `_Default` 30 days, configurable from 1 to 3650 days for project buckets but not for folder or organization `_Default` buckets ([quotas](https://docs.cloud.google.com/logging/quotas)).

**IAM methods** ([IAM audit logging](https://docs.cloud.google.com/iam/docs/audit-logging)), Admin Activity: `google.iam.admin.v1.CreateServiceAccountKey`, `UploadServiceAccountKey`, `DisableServiceAccountKey`, `DeleteServiceAccountKey`, `CreateServiceAccount`, `CreateRole`, `UpdateRole`, `google.iam.v1.WorkloadIdentityPools.SetIamPolicy`. Project, folder and organization allow-policy changes are logged by `cloudresourcemanager.googleapis.com` (the [documentation](https://docs.cloud.google.com/resource-manager/docs/audit-logging) lists `cloudresourcemanager.v3.projects.setIamPolicy` and folder/organization equivalents).

**Workspace** ([login events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/login), [token events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/token), [retention and lag](https://knowledge.workspace.google.com/admin/reports/data-retention-and-lag-times)):

- Login: `login_success`, `login_failure`, `login_challenge`, `suspicious_login`, `suspicious_programmatic_login`, `user_signed_out_due_to_suspicious_session_cookie`, `gov_attack_warning`, `2sv_enroll`, `2sv_disable`, `passkey_enrolled`, `passkey_removed`, `password_edit`, `recovery_email_edit`, `recovery_phone_edit`, `account_disabled_hijacked`; parameters `login_type`, `login_challenge_method`, `is_second_factor`, `is_suspicious`.
- OAuth token: `authorize`, `revoke`, `request`, `deny`, `activity`; parameters `client_id`, `app_name`, `scope`, `client_type`.
- Admin log, User log (formerly Login audit) and OAuth Token log events are kept 6 months and admins can't change that. Login data is near real time; OAuth data can lag "up to a few hours".

## 🔗 Detections Using These Sources

| Source | Rules |
| --- | --- |
| Entra `AuditLogs` | [consent to application](detections/rules/azure/azure_auditlogs_consent_to_application.yml), [service principal credentials added](detections/rules/azure/azure_auditlogs_service_principal_credentials_added.yml), [privileged role member added](detections/rules/azure/azure_auditlogs_privileged_role_member_added.yml) |
| Entra `SigninLogs` | [emergency access account sign-in](detections/rules/azure/azure_signinlogs_emergency_access_account_sign_in.yml) |
| CloudTrail | [root console login](detections/rules/aws/aws_cloudtrail_root_console_login.yml), [access key for other user](detections/rules/aws/aws_cloudtrail_create_access_key_for_other_user.yml), [unexpected web identity subject](detections/rules/aws/aws_cloudtrail_assume_role_web_identity_unexpected_subject.yml) |
| Cloud Audit Logs | [service account key created](detections/rules/gcp/gcp_audit_service_account_key_created.yml), [resource manager setIamPolicy](detections/rules/gcp/gcp_audit_resource_manager_set_iam_policy.yml) |

These rules are syntax-, conversion- and synthetic-event-checked only; see the [detections README](detections/README.md#evidence-interpretation). No Sigma validator checks cloud field names, so compare each field with the references above and with your collector's schema.

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Azure & Entra ID logging coverage](../azure.md)
- [GCP audit coverage](../gcp.md)
- [Detection Engineering](../../IncidentResponse/DetectionEngineering/README.md)
- [README.md](README.md) - Cloud identity section index
- [identity-incident-response.md](identity-incident-response.md) - Using these logs in an investigation
- [detections/README.md](detections/README.md) - Identity detection rules
- [../README.md](../README.md) - Cloud Security section index

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
