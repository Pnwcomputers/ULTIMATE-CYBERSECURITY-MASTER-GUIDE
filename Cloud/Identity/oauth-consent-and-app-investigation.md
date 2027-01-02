# 🧩 OAuth Consent & App Investigation

_Last reviewed: 2026-11-28 (Microsoft Learn and Google Workspace documentation only; no tenant or Workspace organization was queried)_

> [!CAUTION]
> **Authorized use only.** Consent inventories expose which users granted which apps access to mail and files. Run them only in tenants and Workspace organizations you administer, store the output as sensitive case data, and follow your evidence-handling procedure. See [LEGAL.md](../../LEGAL.md).

**Prerequisites:** [Cloud identity index](README.md) · [Identity log sources](identity-log-sources.md)

## 🎯 Purpose

Detect, investigate and remediate illicit OAuth consent grants (consent phishing) in Microsoft Entra ID, and control third-party app access in Google Workspace.

## ⚙️ Function

Explains why consent abuse survives password resets, lists the audit events and inventory steps Microsoft documents, ranks the permissions that matter most, and gives the remediation order. A Workspace section covers the equivalent controls and token audit events.

## 🏆 Goal

Find every app that holds delegated or application access it should not, remove that access cleanly, and stop users from granting it again.

## 📋 When To Use

- A user reports approving an unexpected "app wants to access your account" prompt
- An alert fires on "Consent to application" or on new app credentials
- Periodic review of OAuth grants (Microsoft suggests weekly in large organizations)

## 🎣 Why Consent Abuse Is Different

In an illicit consent grant, the attacker registers an app, tricks a user into consenting, and the app then reads data through its own tokens. Microsoft's [Defender for Office 365 guidance](https://learn.microsoft.com/defender-office-365/detect-and-remediate-illicit-consent-grants) notes that resetting passwords or requiring MFA isn't effective against this attack, because the app is external to the organization. Phishing-resistant sign-in alone does not prevent a legitimately authenticated user from approving an app; sign-in protection does not remove an existing grant.

![Delegated app grants involve signed-in user permissions; application permissions involve the app’s own identity; both require grant-aware containment](../../assets/diagrams/identity-oauth-grant-boundaries.svg)

*Conceptual Microsoft Entra / Graph permission review — [Microsoft Graph permission types](https://learn.microsoft.com/graph/permissions-overview) and [delegated permission grants](https://learn.microsoft.com/graph/api/resources/oauth2permissiongrant).*

A delegated scope authorizes actions on behalf of a signed-in user and does not exceed the user’s resource access. `AllPrincipals` is consent on behalf of all users, not unrestricted access to their content. Application permissions authorize app-only access based on granted roles and applicable resource controls, without a signed-in user. Preserve evidence, disable malicious apps, remove the relevant grants or role assignments and verify residual access; revoking user sessions is a separate decision.

## 🔎 Detection

| Signal | Where | Notes |
| --- | --- | --- |
| "Consent to application" (category ApplicationManagement) | Entra `AuditLogs` | Detection: [`azure_auditlogs_consent_to_application.yml`](detections/rules/azure/azure_auditlogs_consent_to_application.yml) |
| "Add delegated permission grant", "Add app role assignment to service principal" | Entra `AuditLogs` | Delegated vs application permission grants |
| "Add service principal credentials", "Update application - Certificates and secrets management" | Entra `AuditLogs` | Attackers add secrets to existing apps for persistence. Detection: [`azure_auditlogs_service_principal_credentials_added.yml`](detections/rules/azure/azure_auditlogs_service_principal_credentials_added.yml) |
| "Add owner to application" | Entra `AuditLogs` | A new owner can add credentials later |
| "Consent to application" with `IsAdminConsent` = True | Microsoft Purview audit | Tenant-wide grant; Microsoft says entries take 30 minutes to 24 hours to appear in search |
| `authorize` events | Google Workspace OAuth token audit (`applicationName` "token") | Parameters `client_id`, `app_name`, `scope`; lag can be "up to a few hours" |

Activity names come from the [Entra audit activity reference](https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities); Workspace events from the [token activity reference](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/token).

When risk-based step-up consent blocks a user, Microsoft's [app consent playbook](https://learn.microsoft.com/security/zero-trust/security-operations-playbook-app-consent) says the user sees error AADSTS90094 and the audit log records "Consent to application" with Status Reason "Risky application detected".

## 🕵️ Investigation

### Inventory Grants

Microsoft's playbook and the Defender guide both use the community script [Get-AzureADPSPermissions.ps1](https://gist.github.com/psignoret/41793f8c6211d2df5051d77ca3728c09), run after connecting with the Microsoft Graph PowerShell SDK. Review the script before you run it.

```powershell
# Read-only inventory; run from an admin workstation in a tenant you administer
Connect-MgGraph -Scopes "Application.Read.All","User.Read.All"
.\Get-AzureADPSPermissions.ps1 | Export-Csv -Path "Permissions.csv" -NoTypeInformation
```

In the output:

1. `ConsentType` = `AllPrincipals` means an administrator consented to delegated scopes on behalf of all users, not that the app can access every user’s content. Actual access depends on the granted scopes, signed-in user and resource authorization. Review every non-Microsoft app with it.
2. Review the `Permission` column for read/write and `.All` permissions.
3. Check which users granted consent; prioritize executives and administrators.
4. Review `ClientDisplayName` for misspelled, bland or impersonating names.

The Azure portal shows only 90 days of admin consent grants, so the script or exported audit logs give a longer view.

### Rank Permissions By Impact

From Microsoft's [app consent playbook](https://learn.microsoft.com/security/zero-trust/security-operations-playbook-app-consent):

- **Risky delegated permissions:** `Mail.*`, `Contacts.*`, `MailboxSettings.*`, `People.*`, `Files.*`, `Notes.*`, `Directory.AccessAsUser.All`, `user_impersonation`. The playbook states that attackers use a combination of the first six in 99% of attacks.
- **High-impact permissions:** `Application.ReadWrite.All`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `User.ManageCreds.All` and others. An app holding these can escalate to tenant control.

### Scope The Impact

Search the Purview audit log for the affected users and the period the app had access. Microsoft notes that this needs mailbox auditing and activity auditing to have been on **before** the attack. Correlate with `AADServicePrincipalSignInLogs` for the app's `AppId` to see when its tokens were used.

## 🧹 Remediation

1. **Disable the app first, do not delete it.** Microsoft's playbook recommends disabling rather than deleting a malicious app so the evidence remains.
2. **Remove delegated grants** with `Remove-MgOauth2PermissionGrant` and **application role assignments** with `Remove-MgServicePrincipalAppRoleAssignment` ([Defender guide](https://learn.microsoft.com/defender-office-365/detect-and-remediate-illicit-consent-grants)).
3. **Revoke user sessions** for users who consented, if the app or its operator may also hold their tokens; see [session revocation](token-theft-and-session-revocation.md).
4. **Remove added credentials and owners** on any first-party app the attacker touched.
5. **Restrict future consent:** Microsoft recommends restricting user consent to apps from verified publishers and to permissions you select ([manage consent requests](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-consent-requests)); route everything else through the admin consent workflow.
6. **Report** a malicious third-party app through the **Report it here** link on the consent prompt; Microsoft investigates and disables apps it confirms as malicious ([protect against consent phishing](https://learn.microsoft.com/entra/identity/enterprise-apps/protect-against-consent-phishing)).

Apps that Microsoft itself disables show `disabledByMicrosoftStatus` = `DisabledDueToViolationOfServicesAgreement`; tenant admins can't re-enable them, and existing access tokens stay valid until they expire ([protect against consent phishing](https://learn.microsoft.com/entra/identity/enterprise-apps/protect-against-consent-phishing)).

### Admin Consent Workflow Audit

The [admin consent workflow](https://learn.microsoft.com/entra/identity/enterprise-apps/admin-consent-workflow-overview) logs under service "Access Reviews": "Create governance policy template" (workflow turned on), "Delete governance policy template" (turned off), "Update governance policy template" (configuration change), "Create request" (user request) and "Approve all requests in business flow" (both approvals and denials; actor context is limited).

## 🟩 Google Workspace Third-Party App Controls

From [Control which apps access Google Workspace data](https://knowledge.workspace.google.com/admin/apps/control-which-apps-access-google-workspace-data):

- Path: **Security > Access and data control > API controls > Manage App Access**.
- Per-app access levels: **Trusted**, **Limited**, **Specific Google data**, **Blocked**.
- Unconfigured apps: "Allow users to access any third-party apps" (default), allow only apps that request basic info needed for Sign in with Google, or "Don't allow users to access any third-party apps".
- Restricting a Google service revokes the tokens of untrusted apps for that service. The accessed-apps list updates 48 hours after a grant or revoke.
- To remove one app's tokens for one user, use the Directory API [`tokens.delete`](https://developers.google.com/workspace/admin/directory/reference/rest/v1/tokens/delete) (`DELETE https://admin.googleapis.com/admin/directory/v1/users/{userKey}/tokens/{clientId}`, scope `admin.directory.user.security`).

> [!NOTE]
> Google's page does not say explicitly whether marking a single app **Blocked** revokes tokens it already holds. Remove existing tokens with `tokens.delete` and confirm with a later `revoke` event in the token audit log.

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Token theft & session revocation](token-theft-and-session-revocation.md)
- [Identity incident response](identity-incident-response.md)
- [Azure & Entra ID security](../azure.md) - consent and app-registration attack overview
- [OAuth 2.0 & OIDC implementation](../../WebAppSecurity/oauth-oidc-implementation.md) - protocol-side client and authorization-server controls
- [README.md](README.md) - Cloud identity section index
- [detections/README.md](detections/README.md) - Identity detection rules
- [../../PlayBooks/unauth_access.md](../../PlayBooks/unauth_access.md) - Unauthorized access playbook
- [../README.md](../README.md) - Cloud Security section index

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
