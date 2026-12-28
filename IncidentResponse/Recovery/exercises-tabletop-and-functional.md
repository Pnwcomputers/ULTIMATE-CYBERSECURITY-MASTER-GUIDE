# 🎲 Tabletop & Functional Recovery Exercises

_Last reviewed: 2026-11-29 (exercise types from NIST SP 800-84 and SP 800-184; CISA exercise package pages checked, but the Ransomware CTEP Situation Manual itself was not read; the sample injects below are illustrative and were not run with an organization)_

**Prerequisites:** [Recovery index](./README.md) · [Recovery dependency mapping](./recovery-dependency-mapping.md) · [RPO & RTO validation](./rpo-rto-validation.md)

## 🎯 Purpose

Exercise the recovery part of the incident response plan before it is needed, in two forms: a discussion (tabletop) and a hands-on run (functional exercise).

## ⚙️ Function

Defines the two exercise types from NIST SP 800-84, points to the CISA exercise packages and to the SP 800-184 playbook checklist as sources of objectives, and gives an illustrative ransomware recovery tabletop and a functional exercise built on the [backup & restore lab](./labs/backup-restore/README.md).

## 🏆 Goal

Each exercise ends with an after-action report and an improvement list with owners, and with measured results where the exercise was functional.

## 📋 When To Use

- Scheduling the annual or quarterly exercise programme.
- After a major change to backups, identity or the recovery plan.
- Before relying on a restore procedure that has never been run end to end.

---

## 📚 Exercise Types (NIST SP 800-84)

[NIST SP 800-84](https://doi.org/10.6028/NIST.SP.800-84), *Guide to Test, Training, and Exercise Programs for IT Plans and Capabilities* (September 2006):

| Type | SP 800-84 description | Section & templates |
| --- | --- | --- |
| Tabletop exercise | "discussion-based events where personnel with roles and responsibilities in a particular IT plan meet in a classroom setting or in breakout groups to discuss their roles during an emergency and their responses to a particular emergency situation"; typically two to eight hours | Section 4; Appendix A has a sample facilitator guide, participant guide and after action report |
| Functional exercise | Lets personnel "validate their IT plans and their operational readiness for emergencies by performing their duties in a simulated operational environment"; from several hours to several days | Section 5; Appendix B has a sample scenario, tracking form and after action report |
| Test | Uses "quantifiable metrics or expected outcomes to validate the operability of one or more IT systems or system components" | Section 6; Appendix C |

A scripted restore test such as the lab is closest to SP 800-84's **test**; it becomes part of a functional exercise when people carry out the surrounding plan steps.

## 🧭 Other Sources For Objectives

- **CISA Tabletop Exercise Packages (CTEPs).** CISA's [service page](https://www.cisa.gov/resources-tools/services/cisa-tabletop-exercise-packages) describes the packages, and the [cybersecurity scenarios page](https://www.cisa.gov/resources-tools/resources/cybersecurity-scenarios) lists a "Ransomware CTEP Situation Manual - September 2023". Its contents were not reviewed for this guide; read the current package before using it.
- **NIST SP 800-184, Appendix A.** [SP 800-184](https://doi.org/10.6028/NIST.SP.800-184) (December 2016) has a "Checklist of Elements Included in a Playbook" with pre-conditions (for example "Functional and security dependency maps to understand the order of restoration priority"), tactical phase steps (initiation, execution, termination) and strategic phase steps. Each checklist line can become an exercise objective.
- **NIST IR 8374r1.** The ransomware profile asks organizations to "Develop, implement, and regularly exercise an incident response and recovery plan with defined roles and strategies for decision making."

## 🗣️ Illustrative Ransomware Recovery Tabletop

All names and times are invented for the exercise. Adapt the injects to your own plan.

| Time | Inject | Discussion questions |
| --- | --- | --- |
| T+0 | File servers on `fs01.corp.example.test` show mass renames and a ransom note; the backup job ran on schedule an hour later | Who declares an incident? Is the latest backup trusted? Which snapshot predates the event, and how do you know? |
| T+1 h | The backup console rejects the administrator's domain login | How do you reach the backup system if the directory is suspect? Where is the repository password? |
| T+3 h | Two domain controllers show signs of compromise | Do you restore AD or rebuild? Who decides, and on what evidence? See [identity & DNS recovery](./identity-and-dns-recovery.md) |
| T+6 h | Leadership asks when orders can be taken again | Which services come back first? What does the [dependency map](./recovery-dependency-mapping.md) say? What is the measured RTO? |
| T+8 h | Legal asks whether a regulator, the SEC or law enforcement must be told, and whether paying is an option | Who owns each decision? What facts are needed? See [decision records](./decision-records-legal-insurance-regulatory.md) |
| T+24 h | The application team wants to reconnect a restored server | Which gate checks are done? Who signs off? See [known-clean rebuild](./known-clean-rebuild.md) |
| Close | The incident lead proposes ending recovery | What are the termination criteria? Is the after-action report assigned (SP 800-61r3 RC.RP-06 R1)? |

## 🔧 Functional Exercise With The Lab

The [backup & restore lab](./labs/backup-restore/README.md) gives a scripted core that a functional exercise can wrap:

1. **Brief.** Participants receive only the scenario: a destructive event hit the synthetic dataset, and backups kept running afterwards.
2. **Choose the restore point.** Participants list snapshots and must pick the pre-event one; the lab shows that restoring `latest` returns damaged files.
3. **Attempt cleanup as the compromised client.** Show that `forget` fails against the append-only server (exit 3 in CI), and discuss who is allowed to run it and from where.
4. **Restore & verify.** Restore into a new directory and compare hashes against the manifest; record the counts.
5. **Check the repository.** Compare `restic check` with `restic check --read-data`, and discuss how often the full read can be afforded.
6. **Record measurements.** Fill in the [RPO & RTO record](./rpo-rto-validation.md) and note that lab numbers are not real objectives.
7. **Debrief.** Write the after-action report and improvement list.

> [!NOTE]
> Run the lab only as its README describes: synthetic files, loopback servers and an isolated network namespace. Do not point it at production data or a production repository.

## 📝 After-Action Record

| Field | Content |
| --- | --- |
| Exercise type & date | Tabletop, functional exercise or test |
| Objectives | Linked to the plan section or checklist line exercised |
| What happened | Timeline of decisions and actions |
| Measured results | For functional exercises and tests |
| Gaps | Each with owner and due date |
| Plan updates | Sections changed as a result |

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Homelab Scenario 3: ransomware readiness tabletop](../../Homelab/HomeLab_Setup.md#scenario-3-ransomware-readiness-tabletop)
- [Blue Team incident response (enhanced)](../../PlayBooks/BlueTeam_IncResp_Enhanced.md)
- [README.md](README.md) - Recovery section index
- [labs/backup-restore/README.md](labs/backup-restore/README.md) - Lab used for the functional exercise
- [../README.md](../README.md) - Incident Response section index

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
