# 🚑 Identity Incident Response

_Last reviewed: 2026-11-28 (procedure assembled from provider documentation; not exercised against a real tenant, account or organization)_

> [!CAUTION]
> **Authorized use only.** Containment actions in this playbook disable accounts, revoke sessions, remove app access and change trust settings. Use them only in environments you are authorized to respond in, under an incident record, and coordinate with service owners before acting on workload identities. See [LEGAL.md](../../LEGAL.md).

**Prerequisites:** [Cloud identity index](README.md) · [Identity log sources](identity-log-sources.md) · [Incident Response index](../../IncidentResponse/README.md)

## 🎯 Purpose

A cloud identity incident playbook for Microsoft Entra ID, AWS and Google Cloud / Workspace: compromised users, compromised workload credentials, malicious app consent and federation tampering.

## ⚙️ Function

Walks through triage, containment, eradication, recovery and lessons learned. Each step links to the detailed, source-cited procedure in the other guides of this section and to the [identity detections](detections/README.md) that can raise the first alert.

## 🏆 Goal

End the attacker's access across every provider the identity touches, remove the persistence they added, and restore service with evidence preserved.

## 📋 When To Use

- An identity detection fires (role added, consent granted, key created, emergency account used, unexpected federated subject)
- A user reports MFA prompts they did not start, or approving an app they did not expect
- A provider risk signal (Entra ID Protection, Workspace `suspicious_login`) marks an account

## 🧭 Scope Of This Playbook

| Incident type | Typical first signal | Main guide |
| --- | --- | --- |
| Compromised user (password, session or token) | Risky sign-in, impossible-travel style alert, user report | [Token theft & session revocation](token-theft-and-session-revocation.md) |
| Compromised workload credential | New key or secret, API calls from an unknown network | [Token theft & session revocation](token-theft-and-session-revocation.md) |
| Illicit OAuth consent | "Consent to application", Workspace `authorize` | [OAuth consent & app investigation](oauth-consent-and-app-investigation.md) |
| Privilege escalation in the IdP | "Add member to role", `setIamPolicy`, `CreateAccountAssignment` | [Identity lifecycle & privileged access](identity-lifecycle-and-privileged-access.md) |
| Federation or trust tampering | "Set federation settings on domain", new OIDC trust | [Token theft & session revocation](token-theft-and-session-revocation.md) |

For on-premises and endpoint-side unauthorized access (Windows event logs, SSH, brute force), use the [unauthorized access playbook](../../PlayBooks/unauth_access.md) alongside this one.

![Identity response proceeds from triage through containment and eradication; re-enable only after recovery prerequisites, then monitor and learn](../../assets/diagrams/identity-incident-recovery-gates.svg)

*Conceptual authorized response lifecycle — overview of the five playbook phases below, with the recovery decision made explicit. No real incident was tested.*

Confirm evidence and scope, contain new access and account for residual credential use, then remove attacker-added persistence. Before re-enabling an identity, check that eradication is complete and the applicable provider-specific containment limits are met. If not, hold re-enablement and revisit containment or eradication. Recover authentication and credentials, rotate exposed secrets, monitor through the longest relevant lifetime, and address detection and control gaps. The [token revocation guide](token-theft-and-session-revocation.md) is canonical for specific credential boundaries and residual windows.

<a id="1️⃣-triage"></a>
## 🚨 1️⃣ Triage

1. **Confirm the alert against the raw record.** Open the event in the provider log (Entra `AuditLogs`/`SigninLogs`, CloudTrail, Cloud Audit Logs or Workspace reports), not only the SIEM summary.
2. **Identify the identity and its reach.** Which human or workload; which tenants, AWS accounts and Google Cloud projects it can reach through federation, Identity Center assignments or service account impersonation.
3. **Check log availability now.** Retention may be short (Entra Free 7 days; CloudTrail event history 90 days per Region; Workspace 6 months). Export what you need before it ages out; see [identity log sources](identity-log-sources.md).
4. **Establish a timeline** from the first suspicious event: sign-ins (including non-interactive and service principal sign-ins), MFA method changes, consent grants, role and policy changes, new credentials.
5. **Classify severity.** Treat any privileged role, emergency-access account, federation change or tenant-wide consent (`IsAdminConsent` True) as critical.

Correlate with endpoint and email evidence through the [alert-to-case correlation guide](../../IncidentResponse/DetectionEngineering/alert-to-case-correlation.md).

<a id="2️⃣-contain"></a>
## 🚨 2️⃣ Contain

Use the provider-specific sequence to reduce re-entry risk; coordinate changes with service owners, verify resource access and monitor residual sessions. Details and limits are in [token theft & session revocation](token-theft-and-session-revocation.md).

| Step | Microsoft Entra ID | AWS | Google Cloud / Workspace |
| --- | --- | --- | --- |
| Block new sign-ins | `Update-MgUser -UserId <id> -AccountEnabled:$false` (hybrid: `Disable-ADAccount` on-premises first) | Identity Center: add user ID to the deny SCP; IAM user: remove console password | Suspend the user |
| End sessions | `Revoke-MgUserSignInSession -UserId <id>`; disable devices | Role: **Revoke active sessions** (`AWSRevokeOlderSessions`); Identity Center: delete the active session | `users.signOut` |
| Disable workload credentials | Remove the service principal secret or certificate; disable a malicious app (do not delete) | `aws iam update-access-key ... --status Inactive` | `gcloud iam service-accounts keys disable`; disable the service account to revoke issued short-lived credentials |
| Remove app access | `Remove-MgOauth2PermissionGrant`, `Remove-MgServicePrincipalAppRoleAssignment` | Review OIDC/SAML trusts the attacker added | `tokens.delete` per app |

> [!WARNING]
> Every revocation has a residual window: Entra notes a delay of a few minutes for session revocation and does not recall issued access tokens; AWS denies sessions issued before a point about 30 seconds ahead; disabling a Google service account key does not revoke short-lived credentials already issued from it. Keep monitoring through that window.

<a id="3️⃣-eradicate"></a>
## 🚨 3️⃣ Eradicate

Remove everything the attacker may have added. Review the full incident window, not just the first alert.

- **Authentication methods:** MFA methods, passkeys or phone numbers registered during the window; Workspace `2sv_enroll`, `passkey_enrolled`, `recovery_phone_edit`, `recovery_email_edit`.
- **Credentials on apps and roles:** "Add service principal credentials", "Update application - Certificates and secrets management", "Add owner to application"; CloudTrail `CreateAccessKey` (including for other users); `CreateServiceAccountKey` / `UploadServiceAccountKey`.
- **Privilege:** "Add member to role" and PIM eligible assignments; IAM policy attachments (`AttachUserPolicy` and similar); Identity Center `CreateAccountAssignment` and permission-set changes; `setIamPolicy` on projects, folders and organizations.
- **Policy weakening:** Conditional Access policy updates or deletions, named-location changes, security defaults changes.
- **Trust changes:** "Set federation settings on domain", "Set domain authentication", "Add unverified domain"; new IAM OIDC providers or role trust policies; Workload Identity Federation pool changes (`WorkloadIdentityPools.SetIamPolicy`). If a SAML token-signing key may be exposed, follow the two-certificate emergency rotation.
- **Mail and data persistence:** for Microsoft 365, mailbox rules and forwarding (see the [unauthorized access playbook](../../PlayBooks/unauth_access.md)).

<a id="4️⃣-recover"></a>
## ♻️ 4️⃣ Recover

1. Reset the user's password and require re-registration with a phishing-resistant method; see [phishing-resistant authentication](phishing-resistant-authentication.md).
2. Re-enable the account only after eradication is complete, and remove the user ID from the AWS deny SCP no sooner than 12 hours after it was added.
3. Issue new workload credentials through federation instead of new long-lived keys where possible; see [workload identity federation](conditional-access-and-workload-identities.md).
4. Rotate any secrets the compromised identity could read (vaults, parameter stores, CI variables).
5. Watch the identity closely for at least the longest token or session lifetime in play.

<a id="5️⃣-lessons-learned"></a>
## 🎓 5️⃣ Lessons Learned

- Which detection fired first, and how long after the initial access? Add or tune a rule for the earliest event you found; the [detections](detections/README.md) show the expected structure and test evidence.
- Were logs missing or expired? Fix diagnostic settings, trails, sinks and retention.
- Did a control fail open (Conditional Access exclusion, broad OIDC `sub` wildcard, user consent allowed for all apps, long-lived keys)? Record the change and the owner.
- Did break-glass work if it was needed? Schedule the next drill; see [periodic break-glass testing](identity-lifecycle-and-privileged-access.md#-periodic-break-glass-testing).
- Update this playbook and the [unauthorized access playbook](../../PlayBooks/unauth_access.md) with anything that slowed the response.

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Incident Response index](../../IncidentResponse/README.md)
- [Detection Engineering](../../IncidentResponse/DetectionEngineering/README.md)
- [Phishing analysis SOP](../../PlayBooks/sop_phishing_analysis.md)
- [Microsoft Exchange checklist](../../Checklists/microsoft-exchange.md) (on-premises Exchange attack paths)
- [README.md](README.md) - Cloud identity section index
- [detections/README.md](detections/README.md) - Identity detection rules
- [../../PlayBooks/unauth_access.md](../../PlayBooks/unauth_access.md) - Unauthorized access playbook
- [../README.md](../README.md) - Cloud Security section index

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
