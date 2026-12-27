# 🧾 Destructive-Event Evidence Collection

_Last reviewed: 2026-11-29 (summarized from the CISA #StopRansomware Guide and NIST SP 800-209; collection steps link to this repository's forensics guides and were not exercised here)_

> [!CAUTION]
> **Authorized use only.** Collect evidence only from systems you are authorized to handle, under an incident record and your organization's evidence-handling and legal-hold rules. Ask counsel before sharing evidence outside the organization. See [LEGAL.md](../../LEGAL.md).

**Prerequisites:** [Recovery index](./README.md) · [Digital forensics index](../Digital-Forensics/README.md) · [Live response collection](../Digital-Forensics/LiveData/live_data_collection.md)

## 🎯 Purpose

Make sure evidence of a destructive event (ransomware, wiper, mass deletion) is preserved **before** recovery overwrites it, without delaying recovery more than necessary.

## ⚙️ Function

Lists what the CISA guide says to preserve and when, maps each item to the repository guide that covers the collection technique, and gives the recovery-side rules that keep evidence intact.

## 🏆 Goal

A sample of affected systems imaged and memory-captured, volatile and short-retention logs exported, and every restore performed into a location that does not overwrite the evidence.

## 📋 When To Use

- The first hours of a destructive incident, alongside containment.
- Before any restore, reimage or disk repair on an affected system.
- When writing the evidence section of a ransomware playbook.

---

## ⏱️ Order Of Operations

From the [CISA #StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide), Part 2 (response checklist):

| Step | CISA guidance | Evidence consequence |
| --- | --- | --- |
| Isolate (step 1) | Disconnect affected systems; "For cloud resources, take a snapshot of volumes to get a point in time copy for reviewing later for forensic investigation." | Cloud snapshots are taken during containment, not later |
| Power down only as a last resort (step 2) | Power down only if devices cannot be disconnected. CISA notes this "will prevent your organization from maintaining ransomware infection artifacts and potential evidence stored in volatile memory" | Prefer network isolation so memory survives |
| Image & capture (step 9) | "Take a system image and memory capture of a sample of affected devices (e.g., workstations, servers, virtual servers, and cloud servers)" | A sample, not every host; choose ones with the earliest or clearest signs |
| Preserve volatile data (step 9) | "Preserve evidence that is highly volatile in nature—or limited in retention—to prevent loss or tampering (e.g., system memory, Windows Security logs, data in firewall log buffers)." | Export logs that roll over before they are lost |
| Keep the ransom note | Among items law enforcement may want, CISA lists copies of the readme file: "DO NOT REMOVE the file or decryption may not be possible." | Copy the note; do not delete it during cleanup |

## 🧰 Collection Techniques In This Repository

| Evidence | Guide |
| --- | --- |
| Memory and running state | [Live response collection](../Digital-Forensics/LiveData/live_data_collection.md), [Volatility cheat sheet](../Digital-Forensics/Memory/volatility_cheatsheet.md) |
| Disk images | [Drive assessment & forensic write blocking](../Digital-Forensics/Disks/drive-assessment-write-blocking.md), [Autopsy & KAPE](../Digital-Forensics/Disks/autopsy_kape.md) |
| Endpoint artifacts at scale | [Velociraptor artifact triage](../Digital-Forensics/velociraptor-artifact-triage.md) |
| Portable field kit | [Tsurugi Bento portable DFIR](../Digital-Forensics/tsurugi-bento-portable-dfir-guide.md) |
| Offline Windows inspection | [WinPE offline recovery & triage](../Digital-Forensics/pnwc-winpe-recovery-triage.md) |
| Cloud identity logs | [Identity log sources](../../Cloud/Identity/identity-log-sources.md) |

> [!WARNING]
> Do not run file-carving or repair tools (for example PhotoRec or TestDisk) against the original disk of an affected system. As the [drive assessment guide](../Digital-Forensics/Disks/drive-assessment-write-blocking.md) puts it, "assess and image the source before repairing a filesystem or running stress tests", and work on the image.

## 🛡️ Recovery Rules That Protect Evidence

- **Restore somewhere new.** NIST SP 800-209 IS-SS-R7 says recovery copies should be restored "onto an isolated staging (or air-gapped) environment rather than directly onto the target hosts or applications." The [lab](./labs/backup-restore/README.md) restores into a new target directory, so the damaged files stay available for comparison.
- **Keep recovery copies isolated during the incident.** SP 800-209 IR-SS-R2: recovery copies "should remain isolated during incident management."
- **Keep the damaged backup, too.** A backup taken after the event (the lab's `backup-post-event` snapshot) holds the damaged state. On an append-only repository it cannot be removed by the client anyway; do not have an administrator prune it until the investigation no longer needs it.
- **Record hashes.** Hash images and exported logs at collection time and record who holds them.

## 📝 Evidence Log Fields

| Field | Example (illustrative) |
| --- | --- |
| Item | Memory image of `ws042.corp.example.test` |
| Collected by / when | Name, UTC time |
| Method & tool version | As recorded by the collection guide used |
| Hash | SHA-256 of the image file |
| Storage location | Evidence store path, access list |
| Chain of custody | Each handover with time and signature |

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Blue Team incident response (enhanced): evidence checklist](../../PlayBooks/BlueTeam_IncResp_Enhanced.md)
- [Known-clean rebuild](./known-clean-rebuild.md)
- [README.md](README.md) - Recovery section index
- [../Digital-Forensics/README.md](../Digital-Forensics/README.md) - Digital forensics index
- [../README.md](../README.md) - Incident Response section index

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
