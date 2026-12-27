# 🕸️ Recovery Dependency Mapping

_Last reviewed: 2026-11-29 (NIST and Microsoft requirements rechecked; the executable validator was tested with synthetic data, but no real recovery environment was contacted)_

**Prerequisites:** [Recovery index](./README.md) · [Backup isolation & restore testing](./backup-isolation-and-restore-testing.md)

## 🎯 Purpose

Record, before an incident, what each critical service needs in order to run, so that recovery restores things in an order that works and nobody discovers mid-incident that the backup server authenticates against the domain that is down.

## ⚙️ Function

Lists the dependency classes the standards name, gives a recording template and an ordering rule, and shows an illustrative map using reserved example names.

## 🏆 Goal

A dependency map, owned and reviewed, that drives the restore order in the recovery plan and the RTO of each service.

## 📋 When To Use

- Writing or reviewing the recovery plan's restore order (CSF 2.0 RC.RP-02 and RC.RP-04).
- After an architecture change that adds a shared service (identity provider, key management, DNS, CI/CD).
- Before a [functional exercise](./exercises-tabletop-and-functional.md), to choose which dependency chain to test.

---

## 📌 What The Standards Ask For

| Source | Requirement |
| --- | --- |
| NIST SP 800-61r3, RC.RP-04 R1 | "Validate that essential services are restored in the appropriate order." R2: work with system owners to confirm the successful restoration of systems |
| NIST SP 800-61r3, RC.RP-02 R1 | Weigh "timeliness, precision, and reliability (e.g., restoring only the affected files versus restoring all files)" |
| NIST SP 800-209, RA-SS-R1 | Recovery copies must be complete: "storage volumes, critical file systems, databases, software images, certificates, encryption keys, startup files, catalog info, ACLs, virtualization settings, and configuration files" |
| NIST SP 800-209, RA-SS-R2 | "Dependent components, such as Active Directory and DNS, external key management systems should be protected to enable full recovery." Build systems too, where automated build processes configure storage: "source-code repositories, build-environment, and build-procedures should be protected as well" |
| NIST SP 800-209, RA-SS-R3 | Back up and keep available "All of the relevant software and hardware components (e.g., drivers, firmware)" |
| NIST SP 800-209, RA-SS-R4 | The ability to meet RTOs "should be examined holistically, including all dependent and related components (e.g., restoration of data, configuration files, encryption keys)" |
| NIST SP 800-209, RA-SS-R9 | Separate data from the application "to allow for the data to be restored without restoring infected code or software" |
| NIST SP 800-209, RA-SS-R10 | Document the DR plan, "its mapping to production, flows, and test procedures"; "These documents should be backed up as well" |
| CISA #StopRansomware Guide, step 16 | "Rebuild systems based on prioritization of critical services (e.g., health and safety or revenue-generating services)" |

## 🧩 Dependency Classes To Record

| Class | Examples | Questions to answer |
| --- | --- | --- |
| Identity | Active Directory, cloud identity provider, break-glass accounts | Can admins sign in to the backup and hypervisor consoles if the directory is down? |
| Name resolution | AD-integrated DNS zones, external DNS, internal resolvers | Which services fail without DNS, and where are the zone backups? |
| Keys & secrets | Key management service, backup encryption passwords, certificates, vault | Is the backup repository password stored somewhere that survives the incident? |
| Time | NTP source, PDC emulator | Will Kerberos and certificate checks work after restore? |
| Build & deploy | Source repositories, CI/CD, golden images, IaC templates | Can you rebuild if CI is the compromised system? |
| Network | Firewalls, switches, VPN, recovery VLAN | Is there an isolated segment ready for restored systems? |
| Data stores | Databases, file shares, object storage | Which application versions read which backup formats? |
| Out-of-band communication | Phone tree, alternate chat, contact list | Can the team coordinate if email and chat are down? NIST IR 8374r1 asks for "a strategy for out of band communications should normal business communication channels be disrupted" |

## 📝 Recording Template

Record one row per service. Keep the map with the recovery plan and back it up offline with the plan (RA-SS-R10).

| Field | Meaning |
| --- | --- |
| Service | Business name and owner |
| Tier | Restore priority agreed with the business |
| Depends on | Other rows this service needs running first |
| Restore source | Backup set, image or IaC template, and where its offline copy is |
| Credentials needed | Which accounts and secrets the restore requires, and where they are held |
| RTO / RPO | Targets agreed with the owner; see [RPO & RTO validation](./rpo-rto-validation.md) |
| Last tested | Date and evidence link of the last restore test |

## 🗺️ Illustrative Map

All names are reserved examples. Arrows point from a dependency to what depends on it.

```mermaid
flowchart LR
    KMS[Key & secret store] --> BKP[Backup service<br/>backup.example.test]
    DC[Directory & DNS<br/>dc01.corp.example.test] --> BKP
    NTP[Time source] --> DC
    DC --> DB[Database<br/>db.corp.example.test]
    BKP --> DB
    DB --> APP[Order application<br/>app.example.test]
    CI[Build system & IaC templates] --> APP
```

The ordering rule: a service can be restored once every service it depends on has been restored **and verified**. Where two services depend on each other (for example a backup service that authenticates to the directory, and a directory restored from that backup service), record the break in the loop explicitly: a local account, an offline key, or a backup copy that can be read without the directory.

For Active Directory, Microsoft's forest recovery guide sets its own order: start with a writeable DC in the forest root domain, and "always recover a parent domain before recovering a child". See [identity & DNS recovery](./identity-and-dns-recovery.md).

## 🧪 Executable Dependency-Plan Lab

The illustrative graph above is useful for discussion but cannot detect a misspelled service, a hidden cycle, a later-tier prerequisite, or a service with no security acceptance check. The repository's [dependency-plan lab](./labs/dependency-plan/README.md) adds a versioned JSON contract and a standard-library Python validator for those failure modes.

![Five recovery waves with functional and security acceptance gates](../../assets/diagrams/recovery-dependency-plan-waves.svg)

The committed example is deliberately synthetic. Run it from the repository root:

```bash
python3 -B IncidentResponse/Recovery/labs/dependency-plan/validate_plan.py \
  IncidentResponse/Recovery/labs/dependency-plan/plan.example.json \
  --format markdown
```

The report provides:

- deterministic waves: every declared dependency appears in an earlier wave;
- the longest dependency chain based on operator-supplied duration estimates;
- an error for missing references, self-dependencies, duplicate IDs, cycles, later-tier dependencies, incomplete restore-source metadata, or missing functional/security checks; and
- a warning when the computed planning estimate exceeds a declared RTO target.

The tool does **not** discover omitted dependencies, restore anything, prove a backup is clean, measure an RTO, or authorize a production return. The example's 180-minute critical path is a planning calculation, not observed recovery evidence. Use a timed functional exercise and the [RPO/RTO guide](./rpo-rto-validation.md) for measured results.

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Identity & DNS recovery](./identity-and-dns-recovery.md)
- [Known-clean rebuild](./known-clean-rebuild.md)
- [Recovery dependency-plan lab](./labs/dependency-plan/README.md)
- [Data pipeline runbooks & recovery drills](../../Data-Engineering/Phase3/pipeline_observability.md)
- [README.md](README.md) - Recovery section index
- [labs/dependency-plan/README.md](labs/dependency-plan/README.md) - Offline validator, synthetic plan and reproducible evidence report
- [rpo-rto-validation.md](rpo-rto-validation.md) - Turning the map into measured RTO and RPO
- [../README.md](../README.md) - Incident Response section index

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
