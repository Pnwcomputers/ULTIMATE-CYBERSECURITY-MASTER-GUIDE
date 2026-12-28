# 💾 PNWC Recovery Console

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Menu-driven data recovery for customer drives**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-HardwareTesting-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

## 🎯 Purpose

Menu-driven data recovery for customer drives from Windows, macOS, Linux and cameras, on a Manjaro bench PC.

## ⚙️ Function

Wraps GNU ddrescue, The Sleuth Kit, TestDisk/PhotoRec, cryptsetup and rsync in one console that works like the [Bench Console](../py/README.md#bench_menupy-v13---menu-console): one session per job, a findings report, and email.

## 🏆 Goal

Get the readable data off a drive without making its condition worse, and record what was and was not recovered.

## 📋 When To Use

- A drive is failing, was formatted, lost its partitions, or no longer boots
- Files were deleted from a hard drive, USB stick or memory card
- Data has to come off a drive from another operating system

Use it only on drives the owner has authorized you to work on. For evidence, use a validated hardware write blocker and follow [Drive Assessment & Forensic Write Blocking](../../IncidentResponse/Digital-Forensics/Disks/drive-assessment-write-blocking.md) instead.

## 📑 Table Of Contents

- [Set Up](#-set-up)
- [Run A Job](#️-run-a-job)
- [What It Can Read](#-what-it-can-read)
- [Safety Rules Built In](#️-safety-rules-built-in)
- [Where Things Go](#️-where-things-go)
- [Files](#️-files)
- [See Also](#-see-also)

<a id="set-up"></a>
## 🚀 Set Up

```bash
bash install_recovery_tools.sh                  # packages, desktop shortcut, self-test
bash install_recovery_tools.sh --shortcut-only  # only the launcher and desktop icon
```

All packages come from the official repositories. The self-test builds a practice drive in a file and runs the whole process on it, including an attempt to write to the protected drive, which has to fail. Repeat it after system updates with `sudo python3 recovery_menu.py --self-test`.

<a id="run-a-job"></a>
## ▶️ Run A Job

Start **PNWC Recovery Console** from the desktop, or `sudo python3 recovery_menu.py`. **G) Guided recovery** walks through the steps in order:

| Step | What happens |
| :--- | :--- |
| Pick the drive | Lists drives by model and serial. The system and storage drives cannot be picked. The chosen drive is set read-only. |
| Assess | Asks about noise and damage first, then reads SMART data and the system log. No self-test or surface scan is started. |
| Image | `ddrescue` copies the easy areas first and the hard areas after. Ctrl+C pauses; choosing the step again continues. |
| Find volumes | Lists partitions, filesystems and encryption in the image. |
| Copy existing files | Opens each volume read-only and copies customer files, or everything (Settings). |
| Search for deleted files | Uses filesystem records, so names usually survive. |
| Carve by file type | PhotoRec finds files by content. Names, folders and dates are lost. Last resort. |
| Check | SHA-256 list of every file, counts by type, blank files and files whose contents do not match their type. |
| Report | `FINDINGS_REPORT.md` and a printable `FINDINGS_REPORT.html`, with an optional email. |

**D) Copy files to a return drive** copies the results and compares them byte for byte. **X) Delete this job's customer data** removes the image and recovered files but keeps the report.

<a id="what-it-can-read"></a>
## 📖 What It Can Read

| From | Copy files | Deleted files |
| :--- | :---: | :---: |
| Windows: NTFS, FAT, exFAT | ✅ | ✅ |
| Windows: BitLocker | ✅ with the recovery key or password | ✅ |
| macOS: HFS+ | ✅ | ✅ |
| macOS: APFS | ✅ without original file dates | ❌ |
| macOS: FileVault 2 on HFS+ | ✅ with the password or recovery key | ✅ |
| macOS: FileVault on APFS, or a Mac with a T2 or Apple chip | ❌ unlock it on a Mac | ❌ |
| Linux: ext2/3/4 | ✅ | ✅ limited, ext4 clears most block pointers |
| Linux: XFS, Btrfs, F2FS, JFS | ✅ | ❌ carve instead |
| Linux: LUKS, LVM | ✅ LUKS needs the passphrase | LUKS only |
| RAID sets, Storage Spaces, dynamic disks, ZFS | ❌ by hand | ❌ |

The self-test covers NTFS, FAT32, ext4 and LUKS. The others rely on the same steps but have not been tested on this bench.

<a id="safety-rules-built-in"></a>
## 🛡️ Safety Rules Built In

- The customer drive is set read-only in the kernel when it is picked, and checked again before each use. This is **not** a hardware write blocker.
- While the console is open, newly plugged drives come up read-only, are not mounted, and are not joined into RAID arrays. This ends when you quit or reboot.
- Making a drive writable (storage or return drive) needs part of its serial typed in.
- Drives that click, grind, smell burnt or got wet should be powered off and sent to a clean-room lab. The console says so and does not read them unless you override it.
- Encryption keys are typed straight into `cryptsetup` and are not saved.
- SSDs usually erase deleted files on their own (TRIM). Do not promise deleted files from an SSD.

<a id="where-things-go"></a>
## 🗂️ Where Things Go

| What | Where | Emailed |
| :--- | :--- | :---: |
| Report, SMART output, session record | `~/Documents/recovery_sessions/<time>_<client>/` | Report only |
| Image, mapfile, recovered files, `manifest.csv` | `~/Recovery/<time>_<client>/`, or the storage drive chosen in Settings | Never |

Storage needs free space for the whole drive plus the recovered files. Use a healthy, separate drive for anything large. Email uses the settings made in the Bench Console.

<a id="files"></a>
## 🗂️ Files

| File | Purpose |
| :--- | :--- |
| `recovery_menu.py` | The console |
| `recovery_core.py` | Drive safety, imaging, volumes, recovery and checks |
| `recovery_selftest.py` | Practice-drive test |
| `install_recovery_tools.sh` | Packages and shortcut |

[GNU ddrescue manual](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html) · [TestDisk and PhotoRec](https://www.cgsecurity.org/) · [The Sleuth Kit](https://www.sleuthkit.org/)

## 📎 See Also

- [Bench testing scripts](../py/README.md)
- [Drive Assessment & Forensic Write Blocking](../../IncidentResponse/Digital-Forensics/Disks/drive-assessment-write-blocking.md)
- [Digital Forensics](../../IncidentResponse/Digital-Forensics/README.md)

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
