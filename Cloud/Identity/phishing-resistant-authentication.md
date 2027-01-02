# 🔑 Phishing-Resistant Authentication

_Last reviewed: 2026-11-28 (CISA, NIST, FIDO Alliance and provider documentation only; no tenant, account or organization was changed)_

**Prerequisites:** [Applied cryptography: MFA](../../Cryptography/applied-crypto.md#multi-factor-authentication-mfa2fa) · [Security keys & passkeys](../../Cryptography/security-keys-passkeys.md) · [Cloud identity index](README.md)

## 🎯 Purpose

Explain what makes an authenticator phishing-resistant, what CISA and NIST SP 800-63B-4 require, and how to enforce it in Microsoft Entra ID, AWS IAM and Google Workspace.

## ⚙️ Function

Summarizes the standards, compares synced and device-bound passkeys, then lists each provider's enforcement setting and its documented limits. Protocol and hardware details stay in the [Cryptography section](../../Cryptography/security-keys-passkeys.md); this page covers enterprise rollout.

## 🏆 Goal

Every privileged account, and eventually every user, signs in with an authenticator that a look-alike site cannot relay, with a recovery process that does not quietly fall back to a phishable method.

## 📋 When To Use

- Planning an organization-wide passkey or security key rollout
- Choosing between synced and device-bound passkeys for a user population
- Writing the enforcement policy and the account recovery procedure

## 📜 What The Standards Say

**CISA**, [Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf) (October 2022):

- Phishing-resistant MFA is the "gold standard".
- "The only widely available phishing-resistant authentication is FIDO/WebAuthn authentication." PKI-based MFA such as PIV/CAC smart cards is "a less widely available form of phishing-resistant MFA".
- Organizations whose existing MFA is not phishing-resistant "should employ additional prevention and detection controls, such as number matching". For small and medium-size businesses that cannot implement phishing-resistant MFA immediately, it names app- or token-based OTP and mobile push with number matching as the best interim options.

**NIST** [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) (final, July 2025; [CSRC record](https://csrc.nist.gov/pubs/sp/800/63/b/4/final)):

- Phishing resistance comes from **channel binding** (for example client-authenticated TLS, as with PIV/CAC) or **verifier name binding**; "WebAuthn provides phishing resistance through verifier name binding".
- OTP, out-of-band and other manual-entry authenticators are **not** phishing-resistant.
- AAL2: "Verifiers SHALL offer at least one phishing-resistant authentication option at AAL2"; federal staff and contractors must use it.
- AAL3: the authenticator "SHALL have a non-exportable private key and SHALL provide phishing resistance". Syncable authenticators "SHALL NOT be used at AAL3" but may be offered up to AAL2.
- Appendix B: access to the sync fabric "SHALL be protected by AAL2-equivalent MFA", and exported keys are stored only in encrypted form.

## 🔁 Synced vs Device-Bound Passkeys

The [FIDO Alliance](https://fidoalliance.org/passkeys/) defines synced passkeys as "synced between user's devices via a cloud service" and device-bound passkeys as never leaving a single device, including those on FIDO security keys. It states that phishing resistance "is achieved at sign-in whether or not the cryptographic keys are bound to hardware".

| Question | Synced passkey | Device-bound passkey (security key or platform-bound) |
| --- | --- | --- |
| Phishing-resistant at sign-in | Yes | Yes |
| NIST AAL3 | No (up to AAL2) | Yes, if the key is non-exportable |
| Attestation | Not supported in Entra ([synced passkeys](https://learn.microsoft.com/entra/identity/authentication/how-to-synced-passkeys)) | Supported |
| Main residual risk | Compromise of the sync account (cloud keychain) | Loss of the device; needs a second registered key |
| Good fit | Broad workforce rollout | Administrators, break-glass, high-assurance roles |

## 🏢 Per-Provider Enforcement

### Microsoft Entra ID

- **Authentication strengths** ([concept](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths)): the built-in strengths are "Multifactor authentication strength", "Passwordless MFA strength" and "Phishing-resistant MFA strength". The phishing-resistant strength allows FIDO2 security keys, Windows Hello for Business or platform credential, and multifactor certificate-based authentication. Microsoft Authenticator phone sign-in is passwordless but **not** phishing-resistant.
- Apply the strength with a Conditional Access grant of **Require authentication strength**. It cannot be combined with **Require multifactor authentication** in the same policy.
- **Passkey profiles** ([passkeys (FIDO2)](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-passkeys-fido2)): with attestation enforced on a profile, "only device-bound passkeys are allowed". Synced passkeys are enabled through a profile whose passkey types include Synced. Use a separate attested, device-bound profile for administrators.
- Licensing: Conditional Access needs Entra ID P1 ([Conditional Access overview](https://learn.microsoft.com/entra/identity/conditional-access/overview)).

### AWS IAM & Root User

- AWS [supports](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_enable_fido.html) "synced passkeys and device-bound passkeys also known as security keys". A root or IAM user can have up to eight MFA devices.
- Passkeys and security keys can be registered from the console only, not from the CLI or API. U2F is deprecated; new registrations use WebAuthn.
- Root MFA is required ([root user best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html)). Register at least two keys and keep one in the break-glass safe.
- The `CheckMfa` CloudTrail event records `additionalEventData.MfaType` (for example "U2F MFA"), and `ConsoleLogin` records `additionalEventData.MFAUsed` ([console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)). Use these to measure adoption.
- For workforce users, enforce phishing-resistant MFA in the external IdP that federates into IAM Identity Center. Identity Center sign-in events record `CredentialType` values including `WEBAUTHN` ([sign-in events](https://docs.aws.amazon.com/singlesignon/latest/userguide/understanding-sign-in-events.html)).

### Google Workspace & Cloud Identity

- In [2-Step Verification deployment](https://knowledge.workspace.google.com/admin/security/deploy-2-step-verification), the allowed methods are "Any", "Any except verification codes via text, phone call" and "Only security key". "Only security key" also accepts passkeys, which Google says "have the same level of phishing protection".
- Enforcement set with an "On from date" starts 24 to 48 hours after the chosen date. The new-user enrollment period can be set from 1 day to 6 months.
- The Reports API login audit records `passkey_enrolled`, `passkey_removed`, `2sv_enroll`, `2sv_disable`, and the `login_challenge_method` parameter (for example `security_key`) ([login activity events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/login)).

## 🚀 Rollout Plan

1. **Inventory.** Report current methods per user from sign-in logs (Entra `AuthenticationDetails`, AWS `MFAUsed` / `CredentialType`, Workspace `login_challenge_method`).
2. **Admins first.** Require device-bound keys (Entra attested profile, AWS security keys, Workspace "Only security key") for every privileged and break-glass account. Issue two keys per person.
3. **Pilot.** Enable synced passkeys for a pilot group; in Entra, test the Conditional Access policy in report-only mode first.
4. **Interim hardening.** Where phishing-resistant methods are not yet possible, follow CISA's number-matching recommendation, and consider removing SMS and voice where the provider allows it (for example Workspace "Any except verification codes via text, phone call").
5. **Enforce** per population, then remove weaker methods from the allowed list so they cannot be used as a fallback.
6. **Monitor** for method removals and new registrations (Entra audit log, Workspace `passkey_removed` and `2sv_disable`).

## 🛟 Recovery & Factor Replacement

For protocol mechanics and recovery procedures, read the text in [What Is A Security Key?](../../Cryptography/security-keys-passkeys.md#what-is-a-security-key) and the [two-key enrollment checklist](../../Cryptography/security-keys-passkeys.md#practical-enrollment-two-key-policy). This section focuses on enterprise recovery and factor replacement.

Recovery is where phishing resistance is most often lost: an attacker who can talk a help desk into registering a new factor never needs to phish the passkey.

- Require identity proofing that is at least as strong as the method being replaced; see [recovery & factor replacement](../../Cryptography/applied-crypto.md#recovery-and-factor-replacement).
- Prefer a second registered key over any reset path. Record every factor change and alert on changes for privileged accounts.
- Do not let administrators recover their own accounts. Google recommends keeping super admin self-recovery disabled ([super admin best practices](https://docs.cloud.google.com/resource-manager/docs/super-admin-best-practices)).
- After a recovery, revoke existing sessions (see [token theft & session revocation](token-theft-and-session-revocation.md)).

> [!NOTE]
> Phishing-resistant sign-in does not protect a session token stolen *after* sign-in, a malicious OAuth consent, or a leaked workload secret. See [token theft](token-theft-and-session-revocation.md) and [OAuth consent](oauth-consent-and-app-investigation.md).

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Security keys & passkeys](../../Cryptography/security-keys-passkeys.md#passkeys-synced-vs-device-bound)
- [Conditional access & workload identities](conditional-access-and-workload-identities.md)
- [Identity lifecycle & privileged access](identity-lifecycle-and-privileged-access.md)
- [README.md](README.md) - Cloud identity section index
- [../../Cryptography/applied-crypto.md](../../Cryptography/applied-crypto.md) - Authentication method theory
- [../README.md](../README.md) - Cloud Security section index

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
