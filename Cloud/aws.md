# 🟧 AWS Security

> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized assessment,
> education, and defensive research. Test only AWS accounts you own or have
> **explicit written permission** to assess, and follow
> [AWS's customer support policy for penetration testing](https://aws.amazon.com/security/penetration-testing/).
> See [LEGAL.md](../LEGAL.md).

## 🎯 Purpose

AWS security reference - the IAM model, the recurring misconfigurations, how an
account is enumerated and escalated in an authorized test, and how to harden and
monitor it.

## ⚙️ Function

Covers IAM (users, roles, policies, privilege escalation paths), S3 exposure,
instance metadata (IMDS), SSRF exposure, and role-credential risk; enumeration and assessment tooling
(Prowler, ScoutSuite, Pacu), and the hardening/logging baseline (CloudTrail,
GuardDuty, Security Hub, IAM Access Analyzer).

## 🏆 Goal

Let a reader assess an AWS account methodically and recommend concrete hardening
mapped to AWS-native controls and the CIS AWS Benchmark.

## 📋 When To Use

- Authorized configuration review or penetration test of an AWS account
- Looking up IAM privilege-escalation paths or S3/IMDS issues
- Building an AWS hardening and monitoring baseline

## 📑 Table Of Contents

- [Identity & Access Management](#-identity--access-management)
- [S3 Storage Exposure](#-s3-storage-exposure)
- [IMDS, SSRF & Role Credentials](#-imds-ssrf--role-credentials)
- [Enumeration & Assessment](#-enumeration--assessment)
- [Privilege Escalation Paths](#-privilege-escalation-paths)
- [Hardening & Detection](#-hardening--detection)
- [Resources](#-resources)
- [See Also](#-see-also)

<a id="identity--access-management"></a>
## 🔑 Identity & Access Management

![Request context and applicable policy types lead to a per-request authorization decision](../assets/diagrams/aws-request-policy-evaluation.svg)

*Figure 1 — Based on [AWS policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html). Original conceptual review model, not an exhaustive decision tree.*

Review the principal or session, action, resource, conditions and account scope, then consider applicable grants, boundaries, session policies and organization controls. Apply the evaluation rules, including explicit denies, to that request; a boundary or service control policy does not itself grant permission. Key concepts:

- **Users / Groups** - users can have credentials; groups organize user permissions and are not principals that can sign in or assume roles.
- **Roles** - assumable identities with temporary credentials (preferred over keys).
- **Policies** - JSON permission documents; `"Action": "*"` / `"Resource": "*"` and
  `iam:*` are red flags.
- **STS** - issues temporary credentials via `AssumeRole`.

Common IAM problems: over-broad policies, long-lived access keys, no MFA,
unused privileged roles, and policies that allow a principal to **escalate** (edit
policies, create keys, or pass a privileged role).

**See also:** human identity, root-user protection, IAM Identity Center and emergency access are covered in [Identity lifecycle and privileged access](Identity/identity-lifecycle-and-privileged-access.md); GitHub OIDC trust policies and `AssumeRoleWithWebIdentity` in [Conditional Access and workload identities](Identity/conditional-access-and-workload-identities.md). This section stays canonical for policy evaluation and resource IAM.

<a id="s3-storage-exposure"></a>
## 🎯 S3 Storage Exposure

![Access controls, stored-data protection and selected logging address separate S3 risks](../assets/diagrams/aws-s3-independent-controls.svg)

*Figure 2 — Original conceptual control map. These safeguards address different risks and are not substitutes for one another. See AWS documentation for [Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html), [Object Ownership](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html), [default encryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingEncryption.html), and [CloudTrail data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html).*

- **Assess exposure:** Review bucket and access-point policies, Object Ownership and ACL state, and organization-, account-, and bucket-level Block Public Access settings. S3 applies the most restrictive applicable Block Public Access settings. A setting that blocks public access does not mean every cross-account grant is blocked.
- **Interpret access checks carefully:** `aws s3 ls s3://BUCKET` uses the caller's credentials by default. Success does not prove public access; bucket listing and object reading are different permissions. Validate intended access paths and effective policy before reporting exposure.
- **Block public access:** AWS recommends enabling all four Block Public Access settings at account and bucket levels. Confirm application dependencies and any explicitly approved public-content use before rollout; inspect policies and ACLs as well, since the settings are guardrails rather than a complete inventory of every access grant.
- **Use policy-based access where compatible:** New general-purpose buckets default to Bucket owner enforced Object Ownership, which disables ACLs. Review legacy integrations and cross-account upload behavior before changing an existing bucket; then use bucket or access-point policies for access control.
- **Protect data at rest:** S3 automatically applies SSE-S3 to new object uploads by default. Choose SSE-KMS where the use case needs customer-managed key controls, and review existing-object requirements separately. Encryption does not prevent an authorized principal from reading data.
- **Plan recovery deliberately:** Versioning can preserve prior object versions after overwrites or deletes. Enable it where the recovery and retention requirements justify the storage, lifecycle, and data-handling consequences; versioning alone is not a backup or immutable-retention plan.
- **Select access logging intentionally:** CloudTrail trails and CloudTrail Lake event data stores (for eligible existing customers only) do not log S3 object-level data events by default, and data events incur charges. See the [CloudTrail Lake availability change](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-lake-service-availability-change.html). Select the required buckets and API operations, then verify delivery, retention, and access to the resulting logs.

<a id="imds-ssrf-and-role-credentials"></a>
## 👥 IMDS, SSRF & Role Credentials

![IMDSv2 session token acquisition precedes token-bearing metadata requests; AWS role credentials are a separate artifact](../assets/diagrams/aws-imdsv2-token-boundary.svg)

*Figure 3 — Original conceptual exchange based on [EC2 metadata documentation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html). No tokens or credentials were collected.*

When an EC2 instance has an IAM role attached, the Instance Metadata Service (IMDS) can provide temporary role credentials to software on that instance. The IPv4 endpoint is `169.254.169.254`; availability and access depend on instance metadata options. Server-side request forgery (SSRF) creates risk when an application can reach IMDS and make requests the service accepts. IMDSv2 requires a `PUT` request to establish a token session followed by token-bearing `GET` requests; SSRF that cannot issue the required method or control the required headers may be blocked, but IMDSv2 is not a substitute for fixing SSRF or limiting role permissions. See [AWS's IMDS documentation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html).

- **IMDSv1** uses request/response without the IMDSv2 session token; compatible SSRF can expose its metadata.
- **IMDSv2** uses a session token (`PUT` then token-bearing `GET`). Require it where supported, but do not treat it as a universal SSRF fix. Patch the application and scope role permissions too.

```bash
# On an owned test instance: obtain a token and list the role name only.
TOKEN=$(curl -sX PUT "http://169.254.169.254/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" \
  http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

This example stops after listing the role name. It does **not** request or display the role-credential document, so it demonstrates IMDSv2 reachability rather than credential theft. Do not print, copy, or publish real tokens or credentials.

**Defend:** require IMDSv2 (`HttpTokens: required`), set the metadata response
hop limit for the workload network path (AWS recommends `2` for containers), and
scope instance-role permissions tightly. See [AWS metadata options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html).

<a id="enumeration--assessment"></a>
## 🔍 Enumeration & Assessment

Start with the approved account, regions, services, and collection purpose. Use a dedicated assessment identity with the minimum permissions needed for the selected checks. Confirming the caller identity does not show its effective permissions; listing a user's attached policies omits permissions inherited through groups, roles, resource policies, permission boundaries, session policies, and organization controls.

```mermaid
flowchart TB
    A[Confirm written scope:<br/>account · regions · services] --> B[Choose a posture tool<br/>and minimum-permission identity]
    B --> C[Collect only approved<br/>configuration evidence]
    C --> D[Protect raw output<br/>and generated reports]
    D --> E[Validate each result against<br/>effective policies and context]
    E --> F[Report coverage, gaps,<br/>uncertainty, and evidence]
    F --> G[Owner-approved remediation<br/>and scoped retest]
```

The assessment sequence is written scope → minimum-permission identity and selected tool → approved collection → protected output → effective-policy validation → coverage and limitations report → owner-approved remediation and scoped retest.

| Tool | Appropriate use | Limits to record |
|---|---|---|
| [Prowler](https://github.com/prowler-cloud/prowler) | Run selected cloud posture checks, including AWS checks mapped to security standards. | Record the provider, check set, benchmark version, identity permissions, and exclusions. A scanner report is evidence to review, not a compliance determination. |
| [ScoutSuite](https://github.com/nccgroup/ScoutSuite) | Gather configuration through cloud APIs for a point-in-time review and offline report analysis. | Results reflect the account and permissions at collection time; the report can contain sensitive configuration and identity data. |
| [Pacu](https://github.com/RhinoSecurityLabs/pacu) | Adversary-simulation framework for specifically approved, controlled testing. | It is not a posture or compliance scanner. Do not run exploitation modules as part of a configuration inventory. |

Validate candidate IAM findings against the complete request context and all applicable policy types; AWS's [policy evaluation model](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) describes how these controls interact. Document failed or unavailable checks rather than interpreting missing data as a secure result.

Protect collected account inventory and reports under the engagement's data-handling rules. No account configuration should be changed during discovery unless that change is separately approved and recorded.

<a id="privilege-escalation-paths"></a>
## 🚨 Privilege Escalation Paths

Potential privilege-escalation paths depend on resource scope, policy conditions, trust relationships, applicable limits, and additional service permissions. Examples to review:

- `iam:CreatePolicyVersion` / `iam:SetDefaultPolicyVersion` - create or select a permissive version of a managed policy that affects a principal, if the relevant resource/action is allowed.
- `iam:AttachUserPolicy` / `iam:AttachRolePolicy` - potentially attach a more permissive managed policy, subject to allowed targets and constraints.
- `iam:CreateAccessKey` - mint keys for a more privileged user.
- `iam:PassRole` + a compute service (`lambda:CreateFunction`, `ec2:RunInstances`) -
  potentially pass a privileged role to a resource. Service execution permissions and the role's trust policy also matter; `iam:PassRole` alone is not sufficient.

**Assess:** collect identity, resource, trust, session and organization policy evidence for specific candidate actions; a scanner's permission enumeration may be incomplete. **Defend:** restrict privileged actions and `PassRole` to justified targets/conditions. Use boundaries and organization controls where applicable without assuming they grant permissions or cover every principal identically.

<a id="hardening--detection"></a>
## 🚨 Hardening & Detection

![CloudTrail event history covers recent regional management events, while selected data events require configured collection and delivery verification](../assets/diagrams/aws-cloudtrail-event-coverage.svg)

*Conceptual evidence workflow — event history is distinct from configured data-event coverage and verified delivery.*

CloudTrail Event history provides the past 90 days of management events for one account and Region.
For an ongoing record, configure a trail with the retention your investigation needs. Select required
data events explicitly and verify that expected records reach protected storage. S3 object operations such
as `GetObject` and `PutObject` are data events. [AWS Event history limits](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) · [AWS data-event selection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)

- **Logging:** configure multi-Region **CloudTrail** coverage, log-file validation and protected centralized storage; select required data events explicitly. S3 object-level activity is not logged by default merely by creating a trail. Enable appropriate Config recording for resource history.
- **Threat detection:** **GuardDuty** for threat detection; [**Security Hub CSPM**](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-security-score.html)
  aggregates findings and evaluates enabled security standards, including CIS when
  enabled.
- **IAM:** require MFA for human access, prefer temporary credentials, and remove
  long-lived keys where they are not needed. Use [**IAM Access Analyzer**](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings.html)
  for external-access findings; use [policy validation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html)
  and a separate unused-access analyzer for those distinct review tasks. Use **SCPs** as organization-level
  permission guardrails; an SCP does not grant permissions. For MFA device types,
  role-session revocation (`AWSRevokeOlderSessions`) and CloudTrail sign-in events,
  see [Phishing-resistant authentication](Identity/phishing-resistant-authentication.md),
  [Token theft and session revocation](Identity/token-theft-and-session-revocation.md) and
  [Identity log sources](Identity/identity-log-sources.md).
- **Data:** verify encryption choice and key policy (SSE-S3 and SSE-KMS differ), public-access controls and recovery/versioning requirements; encryption does not replace authorization.
- **Network:** restrict management access to approved administrative paths and
  source ranges; avoid exposing management ports to `0.0.0.0/0` or `::/0`.
- Benchmark against the [CIS AWS Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services).

## 📚 Resources

**Source and visual review:** November 20, 2026. Reviewed this guide and its three existing conceptual diagrams. No AWS API calls, account assessment, scanner execution, or exploit reproduction was performed. Tool versions and deployment-specific policy behavior require separate validation.

- [AWS Penetration Testing Policy](https://aws.amazon.com/security/penetration-testing/) - what is allowed without prior approval
- [AWS Well-Architected - Security Pillar](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html)
- [Pacu (AWS exploitation framework)](https://github.com/RhinoSecurityLabs/pacu)
- [Prowler](https://github.com/prowler-cloud/prowler) / [ScoutSuite](https://github.com/nccgroup/ScoutSuite)
- [MITRE ATT&CK Cloud (IaaS)](https://attack.mitre.org/matrices/enterprise/cloud/iaas/)

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Cloud Security section index
- [azure.md](azure.md) - Azure & Entra ID security
- [gcp.md](gcp.md) - Google Cloud Platform security
- [Identity/README.md](Identity/README.md) - Cloud identity security (AWS IAM, Identity Center and STS identity topics)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
