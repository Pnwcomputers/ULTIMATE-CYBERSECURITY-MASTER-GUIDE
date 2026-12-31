# ⚔️ Active Directory - Attacks & Defense Deep Dive

**⚡ Jump to:** [AD Security Assessment Checklist](#️-ad-security-assessment-checklist)

> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized security
> testing, education, and defensive research. Activity without authorization may violate criminal or civil law, contracts, or policy depending on jurisdiction, scope, and conduct. Define written scope and consult qualified counsel where needed. See
> [LEGAL.md](../LEGAL.md).

> **Scope:** Active Directory attack techniques, post-exploitation paths, Kerberos abuse, privilege escalation, and corresponding defensive controls and detection logic. Structured for both red and blue team reference.

## 🎯 Purpose

The full-depth AD attack/defense reference - where [ultimate_cybersecurity_master_guide.md](../ultimate_cybersecurity_master_guide.md)'s Active Directory Attacks section covers the topic briefly, this file goes deep on enumeration, credential attacks, Kerberos abuse, privilege-escalation paths, lateral movement, and domain persistence with matching detection/hardening guidance.

✅ **Quick-reference checklists:** [Active Directory](../Checklists/ActiveDirectory.md) · [Domain Escalation](../Checklists/Domain-Escalation.md) · [Domain Persistence](../Checklists/Domain-Persistence.md) · [Lateral Movement](../Checklists/Lateral-Movement.md)

## ⚙️ Function

10 sections progressing from AD architecture through enumeration, credential attacks, Kerberos abuse, privilege escalation, lateral movement, domain persistence, detection/hunting, defensive hardening, and a closing security assessment checklist. Pairs with 4 dedicated quick-reference checklists ([Active Directory](../Checklists/ActiveDirectory.md), [Domain Escalation](../Checklists/Domain-Escalation.md), [Domain Persistence](../Checklists/Domain-Persistence.md), [Lateral Movement](../Checklists/Lateral-Movement.md)); differs from [c2-frameworks.md](c2-frameworks.md) and [lolbins-lolbas.md](lolbins-lolbas.md), which cover post-exploitation tooling/technique generally rather than AD-specific attack paths.

## 🏆 Goal

A red teamer can execute a full AD compromise chain (enumeration through domain persistence) and a blue teamer can detect and harden against each stage using the same file.

## 📋 When To Use

During AD-focused engagements or assessments, or when building detection/hardening controls against Kerberos abuse, credential attacks, or privilege escalation in a Windows domain.

<a id="table-of-contents"></a>
## 📑 Table Of Contents

- [AD Architecture Overview](#️-ad-architecture-overview)
- [Enumeration & Reconnaissance](#-enumeration--reconnaissance)
- [Credential Attacks](#️-credential-attacks)
- [Kerberos Attacks](#️-kerberos-attacks)
- [Privilege Escalation Paths](#-privilege-escalation-paths)
- [Lateral Movement](#️-lateral-movement)
- [Domain Persistence](#️-domain-persistence)
- [Detection & Hunting](#-detection--hunting)
- [Defensive Hardening](#️-defensive-hardening)
- [AD Security Assessment Checklist](#️-ad-security-assessment-checklist)
- [References](#-references)
- [Cloud Identity Is A Separate Assessment Scope](#-cloud-identity-is-a-separate-assessment-scope)
- [See Also](#-see-also)

<a id="ad-architecture-overview"></a>
## 🏗️ AD Architecture Overview

Active Directory Domain Services (AD DS) has a **logical model** (forests, domains, and organizational units) and a **physical model** (domain controllers, sites, subnets, and replication links). Keeping those views separate helps explain why an OU is not a network location and why a domain can have domain controllers in multiple sites.

```mermaid
flowchart TB
    F[Forest: shared schema,<br/>configuration, and catalog]
    F --> D1[Domain: corp.example]
    F --> D2[Optional child or<br/>tree domain]
    D1 --> OU1[Organizational units<br/>Users · computers · groups]
    D1 --> GPO[Group Policy links<br/>site · domain · OU]
    D1 --> T[Trust paths<br/>inside or across forests]

    subgraph Physical["Physical directory and network"]
      S1[Site A · mapped subnets] --- DC1[Domain controller<br/>AD DS · KDC · DNS as configured]
      S2[Site B · mapped subnets] --- DC2[Domain controller<br/>AD DS · KDC · DNS as configured]
      DC1 <-->|Directory replication| DC2
      SYSVOL[SYSVOL content<br/>policies and scripts] -. replicated separately .- DC1
      SYSVOL -. replicated separately .- DC2
    end

    D1 -. hosted and replicated by .-> DC1
    D1 -. hosted and replicated by .-> DC2
```

The diagram is conceptual: actual domain, site, DNS, Global Catalog, and replication placement varies by deployment. A trust provides an authentication path; it does not grant a user permission to a resource by itself.

### Key AD Components

| Component | Role and security relevance |
|---|---|
| Forest and domain | A forest shares schema and configuration; domains partition directory data and define an administrative and replication scope. Domains in one forest have automatic two-way transitive trusts. |
| Domain controller (DC) | Holds directory replicas and provides domain services. DCs in a domain are peers for directory data, subject to replication and role-specific operations. A DC can also host DNS and a Global Catalog. |
| NTDS.dit | Database file for AD DS directory data on a DC. It contains directory objects and credential-related material protected by the operating system; avoid the misleading shorthand that it simply contains “all hashes.” Protect DCs and backups as highly sensitive. |
| SYSVOL | Replicated share on DCs that holds Group Policy files and scripts. Directory metadata and SYSVOL contents use distinct replication mechanisms and should both be monitored. |
| Global Catalog | A DC role that supports forest-wide searches using a partial replica of objects from other domains; it is not a complete copy of every domain's data. |
| FSMO roles | Five single-master roles handle specific operations: two forest-wide roles (Schema Master and Domain Naming Master) and three per-domain roles (PDC Emulator, RID Master, and Infrastructure Master). |
| Kerberos KDC | A service on a DC that issues ticket-granting and service tickets according to domain policy. The krbtgt account key protects TGTs; it is not an ordinary service account. |
| LDAP and other interfaces | LDAP is a major directory access protocol, but AD DS also exposes other protocols and services. Do not assume every query or authentication event uses LDAP. |
| DNS and sites | DNS records help clients locate AD services. Sites map IP subnets to network locations and inform DC discovery and replication topology; they are not the same as domains or OUs. |

### Trust Types

Trust direction and transitivity are separate properties. Their meaning is relative to the side of the relationship being described, and the resource's access-control rules still determine whether a user can access it.

| Trust relationship | Typical behavior | Review notes |
|---|---|---|
| Parent-child | Automatically created; two-way and transitive within a forest | Follows the domain hierarchy. |
| Forest | Between forest roots; direction and scope are configurable | Confirm name resolution, authentication scope, and access controls on both sides. |
| External | Between specific domains; generally non-transitive | Commonly used for a domain outside the forest; review legacy dependencies before changes. |
| Shortcut (cross-link) | Manually created between domains in the same forest; transitive | Can shorten an authentication path; validate whether it is still needed. |

For assessments, inventory the actual trust direction, transitivity, scope, DNS dependencies, and resource permissions instead of inferring access from a trust's name.

**References:** Microsoft's [Active Directory logical model](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/understanding-the-active-directory-logical-model), [replication concepts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/replication/active-directory-replication-concepts), [FSMO roles](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-fsmo-roles), and [Windows authentication and trust concepts](https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/windows-authentication-concepts).

<a id="enumeration--reconnaissance"></a>
## 🔍 Enumeration & Reconnaissance

Directory inventories and relationship graphs can expose sensitive accounts, sessions, delegation, and privilege paths. Collect only what the approved assessment needs, use the least-privileged approved identity, and protect exports as sensitive security data.

```mermaid
flowchart LR
    A[Confirm owner, scope,<br/>and written authorization] --> M[Choose approved methods<br/>and least privilege]
    M --> S[Limit collection to<br/>required objects and data]
    S --> P[Protect exports,<br/>access, and retention]
    P --> V[Validate findings with<br/>directory owners and evidence]
    V --> R[Remediate by change process<br/>and delete expired exports]
```

### PowerView

For an approved inventory, review domain and forest configuration, privileged group membership, service identities and SPNs, delegation, GPO ownership, trust relationships, and effective ACLs. Confirm data freshness and the account/host scope used. Avoid downloading scripts from untrusted locations or treating an ACL path as proof of exploitability.

### BloodHound

BloodHound graph data can expose sensitive identity relationships, sessions, and possible privilege paths. Use only an owner-approved collection profile and scope; confirm its data categories and permissions before collection. A graph edge is a review lead, not proof that an account is compromised or a path is usable. Limit access to the database and export, document provenance and collection time, and apply retention and deletion rules.

### LDAP Enumeration

LDAP returns information according to server policy and the querying identity's effective rights. Anonymous access varies by configuration and is commonly restricted; do not assume a null bind is permitted or use one outside an explicitly approved test. For authorized reviews, use the approved directory client and account, protect query results, and validate account-control flags against effective directory policy before making a finding.

Microsoft's [Active Directory Security Assessment](https://learn.microsoft.com/en-us/services-hub/microsoft-engage-center/health/ads-assessment-prerequisites) describes the extensive permissions and remote protocols required by its assessment tool; use its current prerequisites when choosing an assessment method. Microsoft's [AD DS authorization model](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/4e11a7e6-e18c-46e4-a781-3ca2b4de6f30) explains that access is controlled through directory-object ACLs and that anonymous operations depend on configuration.

<a id="credential-attacks"></a>
## ⚔️ Credential Attacks

Credential abuse includes password guessing, stolen credential reuse, authentication relay, and secret extraction. These techniques overlap in telemetry; investigate the account, endpoint, protocol, and sequence rather than labeling a single event as proof.

```mermaid
flowchart LR
    A[Authentication anomalies<br/>and endpoint alerts] --> B[Correlate account,<br/>source host, and service]
    B --> C{Credential exposure<br/>or reuse supported?}
    C -->|Unclear| D[Preserve evidence<br/>and gather context]
    C -->|Likely| E[Follow incident plan:<br/>contain host and protect identity]
    E --> F[Recover credentials<br/>and review access]
    F --> G[Verify controls,<br/>monitor, and document]
```

### Password Spraying

Review authentication failures across accounts and sources, then correlate any successful sign-ins and follow-on access. Consider lockout policy, authentication method, expected service activity, and approved testing windows. A high count alone can be caused by stale applications or misconfigured services; do not treat it as an automatic compromise verdict.

### Pass-the-Hash (PtH)

This describes authentication using reusable NTLM credential material. Defenders should investigate unusual NTLM network logons, source-to-destination patterns, privileged account use from workstations, and subsequent service or process activity. Event 4624 with NTLM is a lead, not proof of hash reuse.

### Pass-the-Ticket (PtT)

A reused Kerberos ticket can appear as otherwise valid authentication. Review ticket-related events with endpoint context, account logon patterns, device identity, privilege, and the intended service. Protecting a ticket-granting ticket does not remove every risk: application service tickets and supplied credentials have separate protection considerations.

### NTLM Relay

Relay risk depends on protocol and service configuration. Review unexpected NTLM authentication, name-resolution activity, destination services, and whether the server requires the relevant signing or channel-binding protections.

- Enforce SMB signing where supported and verify effective policy.
- For LDAP, assess signing and channel binding together with the actual bind and transport type. Microsoft notes that LDAP signing alone does not prevent NTLM relay in every scenario.
- Reduce or disable NTLM only through a compatibility-tested, organization-managed migration plan.

See Microsoft's [SMB signing overview](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing) and [LDAP channel-binding guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding).

### Credential Dumping

Treat unusual access to LSASS, credential stores, the SAM, or domain-controller databases as a high-priority investigation signal. Correlate process identity, signer, host role, user activity, security-product telemetry, and approved administration. Credential Guard and LSA protection reduce some credential-theft paths but have platform and application dependencies; Credential Guard does not protect the AD database on domain controllers or every supplied credential. Review Microsoft's [Credential Guard overview](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/) and [LSA protection guidance](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection).

If exposure is suspected, preserve relevant logs and follow the organization's incident-response plan for host isolation, credential/session recovery, and domain-level remediation. Avoid ad hoc password changes on domain controllers; forest-level recovery actions require the current Microsoft procedure and healthy replication.

<a id="kerberos-attacks"></a>
## ⚔️ Kerberos Attacks

Kerberos attack paths often exploit weak service-account secrets, disabled pre-authentication, compromised ticket-signing keys, or excessive delegation. The labels below describe risk patterns for defenders; they are not instructions to obtain or forge tickets.

![Kerberos attack paths: AS exchange (event 4768) abused by AS-REP roasting, TGS exchange (event 4769) abused by Kerberoasting, golden tickets forged with the krbtgt key and used at the KDC, and silver tickets forged with a service key and sent straight to the service](../assets/diagrams/kerberos-attack-paths.svg)

```mermaid
sequenceDiagram
    participant U as User or workload
    participant K as Domain controller KDC
    participant S as Approved service
    U->>K: Request TGT (event 4768)
    K-->>U: TGT after configured authentication
    U->>K: Request service ticket for SPN (event 4769)
    K-->>U: Service ticket
    U->>S: Authenticate to service
    Note over K,S: Correlate DC and endpoint logs.<br/>Visibility depends on audit policy<br/>and protocol context
```

### Kerberoasting

A service ticket for an SPN is encrypted using key material derived from the service account secret. Weak or long-lived secrets may be vulnerable to offline guessing if a ticket is obtained. The ticket is not simply “encrypted with the account's NTLM hash” in every encryption mode.

Review event 4769 for unusual request volume, accounts, source hosts, target SPNs, and encryption types. Validate against service baselines and change history. Prefer managed service accounts where supported, use long randomly generated secrets, limit account privileges, remove stale SPNs, and migrate away from obsolete encryption only after compatibility review.

### AS-REP Roasting

Accounts configured not to require Kerberos pre-authentication can receive a TGT response without first proving knowledge of the account secret. The response material can be subjected to offline guessing. Review event 4768 for pre-authentication type 0 and verify the account's effective configuration. Require pre-authentication unless a documented compatibility exception is approved; protect exceptions with strong managed secrets, limited privileges, and monitoring.

### Golden Ticket

A forged ticket-granting ticket requires compromise of the domain's krbtgt key. Changing an individual user's password does not rotate that domain key. Do not use a fixed ticket lifetime or a single event field as a universal detection claim: ticket policy, implementation, and telemetry affect what is visible.

If krbtgt compromise is suspected, treat it as a domain-level incident. Preserve DC and endpoint evidence and follow Microsoft's current [krbtgt forest-recovery procedure](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password). The supported reset sequence depends on healthy replication and the configured ticket lifetimes; the documented 10-hour wait applies to default policy values.

### Silver Ticket

A service-ticket forgery risk is tied to compromise of the relevant service account key and the service's ticket validation behavior. Review service-account key exposure, SPN ownership, the destination service's logs, and related endpoint sign-ins. Avoid calling this technique inherently stealthy or assuming every service validates or logs tickets identically.

### Diamond Ticket

“Diamond ticket” is a research and tool-community label for a ticket-modification approach involving a legitimate ticket. Treat the label as a hypothesis, not a reliable detection signature. Investigate unusual ticket attributes and subsequent access in the context of the account, device, service, and domain-controller telemetry.

### Constrained Delegation Abuse

Delegation allows a service to act on behalf of a user under configured conditions. Unconstrained delegation can expose delegated credentials to a host when clients authenticate to it; constrained and resource-based constrained delegation limit the target scope but can still be misconfigured or changed by principals with excessive permissions.

Inventory delegation settings and their owners, review changes to delegation attributes and ACLs, remove unnecessary trust, and prefer narrowly scoped configurations. Test service dependencies before changes and monitor privileged service identities and destination access.

<a id="privilege-escalation-paths"></a>
## 🚨 Privilege Escalation Paths

Excessive directory permissions can let a principal change objects, policies, group membership, or replication settings. Treat each path as a permission-review and change-monitoring problem; a graph edge identifies a possible path, not proof that it was used.

```mermaid
flowchart LR
    U[Principal or service identity] -->|Effective object rights| O[User, group, GPO, or domain object]
    O -->|Unexpected change| E[Directory and policy audit events]
    E --> C[Correlate actor, source host,<br/>object, property, and change ticket]
    C --> D{Authorized and expected?}
    D -->|Yes| B[Document baseline<br/>and exception]
    D -->|No or uncertain| I[Preserve evidence<br/>and follow response plan]
```

### ACL Abuse

Review effective permissions and ownership on privileged users and groups, organizational units, domain objects, service accounts, and policy objects. Pay special attention to broad rights such as full control, permission changes, ownership changes, password-reset rights, and group-membership changes. Confirm the trustee, inheritance, scope, and business owner before changing an ACL.

### GPO Abuse

Treat Group Policy Objects as privileged software-deployment mechanisms. Review who can edit each GPO, link it to sites/domains/OUs, change delegation, and modify its SYSVOL content. Compare sensitive policy changes with an approved change record and verify the resulting scope on affected systems. Protect administrative GPOs with limited ownership and staged change review.

### DCSync

Directory replication rights allow authorized principals and domain controllers to replicate directory data. Unexpected replication rights on domain naming contexts, or replication-like activity from an unapproved identity or host, needs urgent review. Event 4662 can provide evidence when appropriate auditing is enabled, but a rule must account for legitimate domain controllers and approved identity or backup products.

### Defensive Review Checklist

- Baseline privileged object owners, ACLs, GPO permissions, and replication rights.
- Verify that only approved principals and domain controllers hold replication permissions.
- Review changes to privileged groups, delegation settings, sensitive ACLs, GPOs, and AdminSDHolder.
- Correlate event 4662 and directory-change events with the actor, source device, object, property, and change window.
- Investigate unauthorized changes through the incident process; preserve relevant DC, endpoint, and Group Policy evidence before remediation.
- Retest access after approved changes and keep a rollback path.

Microsoft notes that SDProp runs every 60 minutes by default on the domain controller holding the PDC Emulator role and reapplies the AdminSDHolder descriptor to protected accounts and groups. An unexpected permission may therefore appear or be overwritten during this cycle; inspect both the template and affected objects. See Microsoft's [protected accounts and AdminSDHolder guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory), [Active Directory attack-surface reduction guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/reducing-the-active-directory-attack-surface), and [delegation of control documentation](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegation-control-wizard).

<a id="lateral-movement"></a>
## ⚔️ Lateral Movement

Remote administration is common in managed Windows environments, so no single logon or remote-management event proves lateral movement. Correlate the destination host, account, source device, process, authentication type, service or task changes, and approved maintenance window.

```mermaid
flowchart LR
    A[Remote logon or<br/>management activity] --> B[Destination: logon<br/>and authentication context]
    B --> C[Correlate WMI, service,<br/>task, process, and network events]
    C --> D[Compare account, host,<br/>role, and change window]
    D --> E{Expected administration?}
    E -->|Yes| F[Document baseline<br/>and retain evidence]
    E -->|No or uncertain| G[Investigate source and<br/>follow response plan]
```

### WMI Execution

For investigations, review the Microsoft-Windows-WMI-Activity/Operational log alongside destination-host Security events, process creation, network telemetry, and the originating account. WMI is also used by inventory, monitoring, and management software; confirm the source host and service owner before escalating.

### PsExec / Service-Based

Remote service creation can support legitimate software deployment and administration. Correlate destination logon events (4624), service-install events (4697 or System 7045 where available), initiating process and binary provenance, and the change record. Event coverage depends on audit policy and platform configuration.

### DCOM Lateral Movement

DCOM/RPC is used by legitimate management software and Windows components. Review unusual remote activation in the context of the account, source system, destination role, process lineage, and firewall/network events. The prior claim that DCOM is inherently “stealthier” than service-based administration was unsupported and has been removed.

### Overpass-the-Hash

This term describes a credential-abuse pattern that can involve NTLM-derived material and Kerberos authentication. Investigate unusual account use across authentication protocols, unexpected source hosts, privileged logons, and subsequent service access. NTLM or Kerberos events on their own do not prove that a hash or ticket was reused.

For log meanings and collection details, see Microsoft's [4624 event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [service-install event reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697), and [WMI activity logging guide](https://learn.microsoft.com/en-us/windows/win32/wmisdk/logging-wmi-activity).

<a id="domain-persistence"></a>
## ⚔️ Domain Persistence

Domain-level persistence can involve privileged ticket-signing keys, protected-object permissions, domain-controller recovery credentials, or changes to directory replication and controller state. Treat these as control-plane incidents: preserve evidence, establish trusted recovery points, and use the organization's forest-recovery runbook.

```mermaid
flowchart LR
    A[Unexpected privileged<br/>authentication or directory change] --> B[Preserve DC, endpoint,<br/>and identity evidence]
    B --> C[Review krbtgt, AdminSDHolder,<br/>DSRM, and DC state]
    C --> D[Compare with approved<br/>baseline and change records]
    D --> E{Domain compromise<br/>supported?}
    E -->|No or unclear| F[Continue scoped<br/>investigation and monitoring]
    E -->|Yes| G[Contain and recover from<br/>trusted backups/runbook]
    G --> H[Rotate affected secrets,<br/>validate replication and access]
```

### Golden Ticket Persistence

Compromise of the krbtgt key can allow forged ticket-granting tickets. Resetting a normal user or administrator password does not rotate the krbtgt key. A forged ticket's lifetime and the evidence available to defenders depend on ticket policy, platform behavior, and what was logged; do not rely on a fixed lifetime or one event ID as a universal detector.

If krbtgt compromise is suspected, follow Microsoft's [supported forest-recovery reset procedure](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password). Check replication health first and follow its password-reset sequence. The 10-hour wait is based on Microsoft's default ticket-lifetime settings; if those settings differ, the minimum wait must exceed the configured lifetime.

### AdminSDHolder Abuse

AdminSDHolder stores the security descriptor template used to protect selected privileged accounts and groups. By default, SDProp runs every 60 minutes on the domain controller holding the PDC Emulator role and reapplies the template where needed. Review both AdminSDHolder and affected protected objects; repeated permission changes can otherwise obscure the source of an unexpected right. See Microsoft's [protected accounts and AdminSDHolder guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).

### DSRM Abuse

Directory Services Restore Mode is a separate recovery account and credential for a domain controller. Protect and rotate it as a recovery secret, restrict who can retrieve it, and audit its use. Microsoft Windows LAPS can manage and back up DSRM passwords when configured; review its [architecture and access-control model](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview). Keep recovery credentials available to authorized recovery staff and protected from ordinary administrative access.

### Skeleton Key

“Skeleton key” describes a class of memory-resident domain-controller compromise claims, not a guaranteed universal password or a standalone detection signature. Investigate unexpected code or module changes on domain controllers, authentication anomalies, privileged sign-ins, and suspicious service or process activity. Confirm findings across multiple DCs and endpoint sources before deciding the scope.

### DCShadow

“DCShadow” describes unauthorized directory changes made through replication-related behavior. Review unexpected domain-controller registration or replication metadata, directory changes to privileged objects, and replication activity from unapproved identities or systems. A name or alert alone does not establish that a rogue domain controller was successfully used; validate against approved DC inventory and change records.

<a id="detection--hunting"></a>
## 🚨 Detection & Hunting

Detection depends on enabled audit policy, object SACLs, event forwarding, and sensor coverage. Treat event IDs as investigation pivots and correlate account, source device, destination, process, object, authentication method, and change context.

```mermaid
flowchart LR
    E[Domain-controller and<br/>endpoint events] --> N[Normalize event fields<br/>and confirm audit coverage]
    N --> C[Correlate identity,<br/>source, target, process, and time]
    C --> B[Compare with approved<br/>accounts, hosts, and baselines]
    B --> A[Analyst validates<br/>competing explanations]
    A --> R[Document evidence,<br/>confidence, and response]
```

### Critical Windows Event IDs

| Event ID | What it records | Investigation use and caveat |
|---|---|---|
| 4624 | A logon session was created on the destination computer | Logon type 3 is a network logon; it does not prove lateral movement or pass-the-hash. |
| 4625 | A logon failed | Correlate accounts, source hosts, protocol, and timing; failures also come from stale applications and configuration errors. |
| 4648 | A process attempted a logon with explicit credentials | Correlate process and resulting session; not a direct PtH label. |
| 4662 | An operation was performed on an AD object, when the applicable SACL is configured | For replication-related review, validate access rights, object, properties, subject, and approved DC/backup sources. |
| 4663 | An attempt was made to access an audited file-system object | Requires an applicable SACL and is not a general directory-service event. |
| 4672 | Special privileges were assigned to a new logon | High-value accounts merit review; this does not by itself mean an administrator account was newly granted rights. |
| 4688 | A process was created | Command-line data requires separate policy/configuration; correlate parent, user, signer, and host role. |
| 4720 | A user account was created | Validate actor, target, source, and approved change record. |
| 4728 / 4732 / 4756 | A member was added to a global / local / universal security group | Prioritize sensitive groups and correlate actor and change window. |
| 4768 | A Kerberos TGT was requested | Pre-authentication type 0 means pre-authentication was not used; verify account configuration and DC audit coverage. |
| 4769 | A Kerberos service ticket was requested | Review unusual SPNs, source, volume, and encryption context; RC4 alone is not proof of abuse. |
| 4771 | Kerberos pre-authentication failed | Correlate failure patterns; this event is not a direct AS-REP-roasting signal. |
| 4776 | NTLM credentials were validated on the authoritative computer | For domain accounts, this is typically a DC; it does not identify the destination or prove pass-the-hash. |
| 5145 | A network share object was checked for requested access | Use with share, account, source, and endpoint context; a check is not proof that data was read. |
| 4697 / 7045 | A service was installed (Security / System log, respectively) | Correlate service name, binary, account, initiating logon, source, and change record. |

See Microsoft's [advanced audit policy reference](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) and [4624 event details](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624). The exact fields and event volume vary by OS version and audit configuration.

### Kerberoasting Detection

RC4 service tickets (4769 with ticket encryption type 0x17) are a review signal, not proof of Kerberoasting; legacy applications may still require RC4. Baseline service accounts and client systems, then correlate ticket volume, SPN targeting, source host, account, and approved encryption support. Microsoft documents changes to 4768/4769 RC4 telemetry across supported Windows Server updates; confirm the event version and fields before building a query. See [Detect and Remediate RC4 Usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos).

### DCSync Detection

Event 4662 is generated only when the appropriate directory-object SACL is configured and a matching operation occurs. Review replication-related rights GUIDs on the domain naming context, the subject account, source host, and approved domain-controller or backup activity. Avoid fixed PowerShell property indexes and blanket filters for account names ending in dollar signs; those can silently miss events or exclude legitimate and unauthorized computer identities. Use the documented event schema and parse named XML fields.

### Lateral Movement Detection

Correlate destination-side logon events with service installation, process creation, WMI activity, network telemetry, and approved management windows. Event 7045 comes from the System log and event 4697 from the Security log; fields and availability differ. Workstation-to-workstation traffic can be a useful local baseline, but some support and peer-management workflows legitimately use it.

WMI Operational events can show provider or activity details, but an event ID alone does not distinguish remote administration from malicious use. Correlate the account, client host, namespace/operation where available, destination process, and change record.

### BloodHound Detection (SharpHound)

Directory graph collection can produce LDAP and endpoint telemetry, but volume varies with collection methods, domain size, audit settings, and normal management activity. Event 1644 requires appropriate LDAP diagnostic configuration and is not universally available. Prefer a baseline of approved directory queries and use multiple signals; do not treat query volume alone as proof of a specific collector.

### Sigma Rules

The earlier inline Sigma fragments mixed generic field names and filters that could suppress legitimate or unauthorized activity. Before using a rule, map the source event fields for the actual collector and event version, validate field types and filter logic, test against known benign activity, and include an owner-approved exception list. Use SigmaHQ's maintained [rule repository](https://github.com/SigmaHQ/sigma) and [specification](https://sigmahq.io/sigma-specification/) for current syntax; do not copy a fragment as a production rule without validation.

<a id="defensive-hardening"></a>
## 🛡️ Defensive Hardening

Use a staged program: inventory dependencies, establish an approved baseline, pilot controls, monitor compatibility, and expand with a rollback path. The right settings depend on domain functional level, supported Windows versions, business applications, and recovery requirements.

### Privileged Access Model

This tier model is illustrative. Define trust boundaries for the actual environment, use separate privileged identities, and administer higher-trust systems from dedicated hardened workstations. Segmentation reduces credential reuse across tiers; it does not guarantee that compromise cannot cross a boundary.

```mermaid
flowchart TD
    T0[Tier 0: identity and<br/>directory control plane] -->|Dedicated admin path| P0[Hardened admin workstation]
    T1[Tier 1: server and<br/>application administration] --> P1[Separate admin identity<br/>and approved management host]
    T2[Tier 2: user devices<br/>and support] --> P2[Scoped support identity]
    P2 -. no higher-tier credentials .-> T1
    P1 -. no Tier 0 sign-in .-> T0
    P0 -->|Strong authentication,<br/>monitoring, and recovery| T0
```

### Credential Hygiene

| Control | Guidance and limitation |
| --- | --- |
| Credential Guard and LSA protection | Use on supported, compatible devices and verify actual enablement. Credential Guard protects selected secrets through VBS but does not protect the AD database on domain controllers or every supplied credential. Test applications and delegation dependencies before rollout. |
| Protected Users | Consider only for eligible privileged accounts after testing authentication and service dependencies. Its restrictions can prevent legacy protocols or delegation patterns from working. |
| Name-resolution protocols | Assess LLMNR, NetBIOS name service, and local network dependencies. Disable or restrict them through managed policy where compatible; disabling one protocol does not remove every name-resolution or relay risk. |
| Privileged sign-ins | Keep daily and administrative accounts separate, limit where privileged accounts can sign in, and monitor use from unapproved hosts. |

Microsoft's [Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/), [LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection), and [Protected Users group](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group) documentation lists prerequisites and compatibility limits. Credential Guard is enabled by default on eligible domain-joined, non-domain-controller devices on specified newer Windows versions, unless explicitly disabled; verify rather than assume.

### Kerberos Hardening

- Prefer managed service accounts where supported, long randomly generated secrets, least privilege, and periodic review of SPNs.
- Require Kerberos pre-authentication unless a documented exception is necessary and approved.
- Inventory RC4 use and migrate to supported stronger encryption only after reviewing account keys, clients, and service dependencies. AES does not prevent ticket requests or offline guessing against weak service-account secrets.
- Do not rotate the krbtgt password on an arbitrary schedule or use an archived helper script. For suspected compromise, follow Microsoft's supported forest-recovery procedure after checking replication health and configured ticket lifetimes.

See Microsoft's [service-account guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts), [Kerberos RC4 remediation](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos), and [krbtgt recovery procedure](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password).

### ACL Hardening

Review effective permissions on the domain root, privileged groups and users, AdminSDHolder, GPOs, service accounts, and replication rights. Check the trustee, scope, inheritance, ownership, and business purpose; keep an approved baseline and investigate unexpected changes. Avoid broad searches or bulk permission changes without a scoped plan and tested recovery path.

Active Directory Recycle Bin is a forest-wide feature and cannot be disabled after it is enabled. Confirm functional-level prerequisites, recovery objectives, retention, and approval before enabling it. See Microsoft's [Recycle Bin guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/active-directory-recycle-bin).

### LAPS (Local Administrator Password Solution)

Use supported native Windows LAPS to rotate local administrator passwords and, where configured, manage DSRM passwords. Plan migration if the environment still uses legacy Microsoft LAPS; the legacy MSI is deprecated on newer Windows versions. Restrict password-read permissions, audit access, and verify password rotation and backup before relying on it for recovery. See Microsoft's [Windows LAPS overview](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview).

### Monitoring & Alerting Priorities

| Review signal | Correlate with | Limitation |
|---|---|---|
| 4662 events with replication-related rights | Subject, source host, naming context, SACL coverage, approved DC and backup identities | Events require the applicable object SACL; legitimate replication creates activity. |
| Privileged account logons from unexpected devices | Logon type, identity tier, source/destination, authentication method, and maintenance context | A Tier 0 sign-in outside a domain controller can be expected from an approved administrative workstation. |
| Changes to AdminSDHolder, protected groups, and replication ACLs | Actor, object, property, source, approval, and subsequent use | Change evidence needs object auditing and a known baseline. |
| Unusual 4769 service-ticket patterns or RC4 use | SPN, client, account, event version, service baseline, and dependency inventory | RC4 use and high request volume have benign causes. |
| Workstation-to-workstation SMB or remote administration | Account, endpoint role, service/process events, and approved support tools | Some environments legitimately use peer support or management workflows. |
| New privileged-group membership or SPNs | Actor, target object, service owner, and change record | Configuration changes are not inherently malicious. |

SMB signing can reduce certain SMB relay risks but does not by itself address all NTLM relay paths. Pair protocol-specific controls with LDAP signing/channel-binding review, NTLM reduction planning, and monitoring; see Microsoft's [SMB signing](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing) and [LDAP channel-binding guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding).

<a id="ad-security-assessment-checklist"></a>
## ☑️ AD Security Assessment Checklist

Use this as a scoping aid, not a universal pass/fail list. Record the directory scope, evidence source and date, owner, approved exceptions, confidence, and remediation plan for each finding.

```mermaid
flowchart LR
    S[Define forest and<br/>domain scope] --> E[Collect approved<br/>configuration evidence]
    E --> V[Validate effective policy,<br/>permissions, and coverage]
    V --> O[Review exceptions<br/>with control owners]
    O --> P[Prioritize changes,<br/>pilot, and track]
    P --> R[Verify outcome<br/>and retain evidence]
```

| Area | Review questions | Evidence and caution |
|---|---|---|
| Effective authentication policy | What domain and fine-grained password policies apply? Which accounts do not require pre-authentication or have exceptions? | Review effective policy and account settings; document compatibility exceptions and owners. |
| Account lifecycle | Which accounts are disabled, unused, expired, or configured with non-expiring passwords? | Use organization-defined inactivity criteria and reliable logon sources; replication and service use can make a single last-logon field misleading. |
| Kerberos service accounts | Which SPNs belong to user-managed service identities, and are their secrets, privileges, and encryption support appropriate? | Review owners, secret-management method, ticket activity, and dependencies. Do not equate an SPN or RC4 event with compromise. |
| Privileged groups and accounts | Who belongs to Domain Admins, Enterprise Admins, Schema Admins, and other high-impact groups? Where may those identities sign in? | Compare with approved membership and access paths; investigate nested groups and emergency accounts. |
| Credential protections | Are Credential Guard, LSA protection, and Protected Users appropriate for each device/account role? | Confirm prerequisites and application compatibility. Protected Users is not a blanket requirement for every privileged identity. |
| Service and local administration | Which services use privileged identities, and which users have local administrator rights on each device group? | Prefer managed service identities and scoped administration; confirm password rotation and read permissions for Windows LAPS. |
| Delegation | Are unconstrained, constrained, and resource-based constrained delegation settings needed and narrowly scoped? | Verify the service owner, target services, ACLs, and change records. |
| Directory and policy ACLs | Who can change privileged groups, AdminSDHolder, domain-level replication rights, GPOs, and computer-object delegation attributes? | Review effective rights and inheritance; validate changes against approved baselines and auditing coverage. |
| Protocol protections | What SMB signing, LDAP signing/channel-binding, NTLM, WDigest, LLMNR, and NetBIOS settings are in effect? | Check actual negotiation and dependencies. SMB signing does not prevent every NTLM relay path; stage protocol changes. |
| Monitoring and recovery | Are required DC and endpoint events collected, forwarded, retained, and searchable? Is forest recovery current and tested? | Confirm 4662 SACL coverage where needed, event volume, log retention, trusted backups, and a documented krbtgt recovery procedure. |

For current behavior and prerequisites, consult Microsoft's [Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/), [Protected Users](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group), [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview), [krbtgt recovery](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password), [SMB signing](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing), and [LDAP channel-binding guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding).

<a id="references"></a>
## 📚 References

- [BloodHound](https://github.com/SpecterOps/BloodHound)
- [PowerView / PowerSploit](https://github.com/PowerShellMafia/PowerSploit)
- [Impacket](https://github.com/fortra/impacket)
- [Rubeus](https://github.com/GhostPack/Rubeus)
- [MITRE ATT&CK: Credential Access](https://attack.mitre.org/tactics/TA0006/)
- [SpecterOps BloodHound Blog](https://specterops.io/blog/)
- [Harmj0y AD Security Blog](https://blog.harmj0y.net/)
- [Microsoft AD Security Best Practices](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/executive-summary)
- [Pingcastle AD Health Check](https://www.pingcastle.com/)
- [Purple Knight](https://www.semperis.com/purple-knight/) - Free AD assessment tool

<a id="cloud-identity-is-a-separate-assessment-scope"></a>
## 🔭 Cloud Identity Is A Separate Assessment Scope

[GraphSpy](https://github.com/RedByte1337/GraphSpy) is a Microsoft Graph-oriented platform for **Microsoft Entra ID / Microsoft 365** assessments. It is relevant to a hybrid identity engagement, but **not** a drop-in replacement for on-premises Active Directory tools in this chapter. Evaluate tenant-specific consent, Graph permissions and audit visibility separately; keep tokens and customer data out of logs and public issues, and obtain explicit scope authorization.

**See also:** [Cloud Identity Security](../Cloud/Identity/README.md) for Entra ID, AWS and Google Cloud identity hardening, log sources and incident response.

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Tradecraft section index
- [c2-frameworks.md](c2-frameworks.md) - C2 that executes AD post-exploitation
- [lolbins-lolbas.md](lolbins-lolbas.md) - LOLBins used in AD lateral movement
- [../Checklists/ActiveDirectory.md](../Checklists/ActiveDirectory.md) - AD attack checklist
- [../Checklists/Domain-Escalation.md](../Checklists/Domain-Escalation.md) - Domain escalation checklist
- [../Checklists/Domain-Persistence.md](../Checklists/Domain-Persistence.md) - Domain persistence checklist

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
