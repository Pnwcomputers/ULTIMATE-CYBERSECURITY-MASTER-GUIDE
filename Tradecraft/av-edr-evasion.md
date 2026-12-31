# ⚔️ AV/EDR Evasion - Detection & Defense Deep Dive

> [!CAUTION]
> **Defensive scope:** This guide describes evasion behaviors and detection limits. Routine response follows delegated role and policy; active validation requires a scoped, owner-approved test. Legal consequences depend on conduct and applicable rules. See [LEGAL.md](../LEGAL.md).

## 🎯 Purpose

AV/EDR evasion techniques reference for blue team and purple team - covering how each evasion technique works, what artifacts it leaves, and how to detect, hunt, and harden against it.

## ⚙️ Function

Summarizes common evasion behavior patterns, endpoint and network artifacts, detection limitations, hunting ideas, and defensive hardening. Examples focus on indicators and controls rather than bypass implementation.

## 🏆 Goal

Give defenders a complete technical understanding of evasion techniques so they can tune EDR rules, write detection logic, and understand which controls are effective against which techniques.

## 📋 When To Use

- Building EDR/AV detection rules for a specific evasion technique
- Understanding why a payload evaded a specific security control
- Planning an approved detection-validation exercise with defined scope and cleanup
- Security tool evaluation: testing which detections a control actually fires

> **Scope:** How attackers evade antivirus and endpoint detection/response solutions - technique concepts, how each works, what artifacts it leaves, and how defenders detect, hunt, and harden against it. Structured for blue team and purple team practitioners.

✅ **Quick-reference checklists:** [Defense Evasion / Stealth & Defense Impairment](../Checklists/Defense-Evasion.md) · [AppLocker Bypass](../Checklists/AppLocker.md)

<a id="table-of-contents"></a>
## 📑 Table Of Contents

- [EDR Architecture & Detection Layers](#️-edr-architecture--detection-layers)
- [Static Evasion Techniques](#️-static-evasion-techniques)
- [AMSI Tampering & Detection](#️-amsi-tampering--detection)
- [ETW Tampering](#️-etw-tampering)
- [API Hook Evasion](#️-api-hook-evasion)
- [Syscall Abuse](#️-syscall-abuse)
- [Process Injection Overview](#️-process-injection-overview)
- [In-Memory Execution](#️-in-memory-execution)
- [Sleep Obfuscation & Memory Evasion](#️-sleep-obfuscation--memory-evasion)
- [Behavioral Evasion Techniques](#️-behavioral-evasion-techniques)
- [Detection Engineering Priorities](#-detection-engineering-priorities)
- [Defensive Hardening](#️-defensive-hardening)
- [Purple Team Validation](#-purple-team-validation)
- [Analysis Environments & Tooling Reference](#️-analysis-environments--tooling-reference)
- [References](#-references)
- [See Also](#-see-also)

<a id="edr-architecture--detection-layers"></a>
## 🏗️ EDR Architecture & Detection Layers

Understanding where EDR detects is essential to understanding what attackers try to bypass - and therefore what defenders must protect.

```text
┌──────────────────────────────────────────────────────────────────┐
│  Layer 1: Static File Scanning          (AV signatures, YARA)    │
│  Layer 2: AMSI                          (Script content scanning) │
│  Layer 3: ETW Providers                 (Kernel + user telemetry) │
│  Layer 4: Kernel Callbacks              (Process/thread/image)    │
│  Layer 5: User-Mode API Hooks           (ntdll inline hooks)      │
│  Layer 6: Behavioral Analytics          (ML, rule engines)        │
│  Layer 7: Network Inspection            (DNS, TLS metadata)       │
└──────────────────────────────────────────────────────────────────┘
```

**Key insight for defenders:** Attackers who are "EDR-aware" target specific layers. Detection gaps appear when one layer is bypassed but others aren't compensating. Defense-in-depth across all layers is the goal - no single layer is sufficient.

**Conceptual behavior-to-control map:** Product coverage varies by vendor, policy, and sensor health. A missing event is not proof that behavior did not occur.

```mermaid
flowchart LR
    B[Endpoint behavior] --> S[Available sensors: AMSI, ETW, kernel, file, process, network]
    S --> C[Collection and normalization]
    C --> A[Correlated analytic]
    A --> D[Alert with evidence and confidence]
    D --> H[Analyst validation and response]
    H --> P[Policy tuning and coverage checks]
    P --> S
    S -. Sensor disabled or event unavailable .-> U[Unverified visibility gap]
    U --> H
```

### How EDR Instruments The Endpoint

**User-mode hooks (most common):** The EDR injects a DLL into every process. That DLL overwrites the first few bytes of sensitive Windows API functions in `ntdll.dll` with a jump to the EDR's inspection code. When a process calls `NtCreateThread`, for example, execution is redirected to the EDR before the syscall happens.

**Kernel callbacks:** EDRs register callback routines in the Windows kernel for events like process creation (`PsSetCreateProcessNotifyRoutine`), image load, and thread creation. These fire regardless of user-mode tampering.

**ETW providers:** Windows Event Tracing provides a high-throughput telemetry channel. EDRs subscribe to ETW providers for PowerShell, .NET CLR activity, DNS, network connections, and more.

**Minifilter drivers:** EDR kernel drivers intercept file system operations to scan files on read/write/execute.

<a id="static-evasion-techniques"></a>
## ⚔️ Static Evasion Techniques

### How It Works

Static analysis examines a file's content without executing it - AV signatures, hash matching, YARA rules, and string scanning. Attackers modify payloads so the static signature no longer matches.

**Common techniques:**

| Technique | How | What Changes |
|---|---|---|
| Encryption | XOR, AES encrypt shellcode | Raw bytes no longer match signature |
| Encoding | Base64, hex, custom encoding | Transforms byte patterns |
| Compression | LZMA, zlib compress payload | Alters byte distribution |
| Polymorphism | Mutate code on each generation | New hash/signature per sample |
| PE modification | Change section names, imports, headers | Header-based signatures fail |
| Packing | Runtime unpack/decrypt to memory | No static payload on disk |

### Defender Perspective

**What attackers try to avoid:**
- Known byte sequences (shellcode stubs, string literals)
- Known PE structure characteristics (section names, import tables)
- Known file hashes

**Detection opportunities:**

**Entropy analysis** - Encrypted/compressed payloads have high entropy (close to 8.0 bits/byte). High-entropy sections in PE files are anomalous.

```python
# Detect high-entropy sections in PE files
import math
from collections import Counter

def section_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c/length) * math.log2(c/length) for c in counts.values())

# Thresholds:
# Legitimate code:     ~6.0–6.5 entropy
# Compressed data:     ~7.5–8.0 entropy  
# Encrypted shellcode: ~7.8–8.0 entropy
# Flag sections above ~7.2 for investigation
```

**Behavioral detonation** - Even if static evasion succeeds, the payload must execute. Sandbox detonation catches behavior that static misses.

**Memory scanning** - Payloads decrypt at runtime. The decrypted shellcode in memory can then match signatures. EDRs with memory scanning (PE-sieve, Moneta, Elastic memory scanning) catch this post-decrypt.

**YARA - hunt for high-entropy PE sections:**

```yara
import "pe"
import "math"

rule HighEntropyPESection {
    meta:
        description = "PE with a high-entropy section - possible packing or encryption"
    condition:
        uint16(0) == 0x5A4D and
        for any section in pe.sections : (
            section.raw_data_size > 0 and
            math.entropy(section.raw_data_offset, section.raw_data_size) > 7.2
        )
}
```

<a id="amsi-tampering-and-detection"></a>
## ⚔️ AMSI Tampering & Detection

AMSI allows supported script hosts to submit content to antimalware providers. Coverage depends on the host, provider, configuration, and health of the endpoint; do not assume every script path is inspected.

### Behavioral Indicators

| Pattern | Evidence to correlate |
|---|---|
| Unexpected changes to script-scanning state or AMSI-related memory | Process, memory-protection, module-load, and EDR tamper telemetry |
| Reflection or runtime manipulation targeting script-host internals | Script Block Logging (if enabled), process lineage, .NET/runtime events, and EDR alerts |
| Legacy or unusual scripting engine invocation | Process creation, installed engine inventory, policy, and parent process |

Event ID 4104 is PowerShell Script Block Logging, not an AMSI-specific event and not a complete bypass detector. It may be absent, disabled, incomplete, or tampered with. Treat it as one evidence source and correlate with antimalware-provider events, process creation, memory telemetry, application-control logs, and network activity.

Enable and retain script logging through centrally managed policy, protect the policy and event channel, and verify event collection from representative hosts. Logging improves visibility but does not itself prevent script execution.

<a id="etw-tampering"></a>
## ⚔️ ETW Tampering

### How ETW Works

Event Tracing for Windows is a kernel-level logging infrastructure. ETW providers exist for PowerShell, .NET CLR activity, process creation, network connections, DNS, WMI, and more. EDRs subscribe to these channels for telemetry.

### Evasion Approach: Patching EtwEventWrite

`EtwEventWrite` in `ntdll.dll` is the user-mode function that submits events to ETW. Patching it with a `RET` instruction suppresses the user-mode ETW events that process writes through `EtwEventWrite` - the function returns immediately without writing anything. Kernel-mode providers (for example, Microsoft-Windows-Threat-Intelligence) are not affected.

**What defenders see:**
- `VirtualProtect` + memory write to `ntdll.dll`'s `EtwEventWrite` address in the process
- Sudden absence of expected ETW telemetry from a process that was previously generating it
- EDRs with kernel-mode sensors observe the memory modification even if user-mode telemetry stops

### Evasion Approach: .NET ETW Disable Via Reflection

.NET's ETW integration goes through a managed provider. Reflection can access and disable the provider's internal enabled flag, stopping .NET and PowerShell ETW events.

**What defenders see:**
- Reflection targeting ETW-related fields in `System.Management.Automation.Tracing`
- Captured in Script Block Logging if AMSI is still active at time of execution

### Detection

**Kernel callbacks are ETW-tamper-resistant.** EDRs that use kernel driver callbacks for core telemetry are unaffected by user-mode ETW patching. Modern EDRs prioritize kernel-mode collection over ETW for critical events.

**Detect via telemetry gap analysis:** A process that is active but generating zero ETW events (especially PowerShell with no Script Block logs) is itself anomalous.

**Detecting ETW patching:** In-process patches to `EtwEventWrite` are not visible to Sysmon (Event ID 10 records handle opens to other processes, never writes to `ntdll.dll`), so a Sysmon-based Sigma rule cannot catch them. Use EDR memory-integrity telemetry or the Microsoft-Windows-Threat-Intelligence ETW provider (available to PPL-protected anti-malware services), and check the maintained [SigmaHQ rules](https://github.com/SigmaHQ/sigma) for current ETW-tampering detections, such as registry or environment-variable based ETW disabling.

<a id="api-hook-evasion"></a>
## ⚔️ API Hook Evasion

### How EDR Hooks Work

When an EDR's agent DLL is injected into a process, it hooks sensitive API functions in `ntdll.dll` by overwriting the first bytes with a jump to the EDR's inspection code:

```text
Normal: Process → ntdll!NtAllocateVirtualMemory → syscall → kernel
Hooked: Process → ntdll!NtAllocateVirtualMemory → [JMP to EDR] → EDR inspects → syscall → kernel
```

The EDR examines parameters and context, then allows or blocks the call.

### Evasion Approach: Unhooking

Some malware attempts to restore modified bytes in `ntdll.dll` to avoid user-mode hooks in that process. This can reduce visibility from that hook alone; kernel telemetry, ETW, memory scanning, and behavioral detections may still observe the activity.

**Why it's detectable:**
- Loading `ntdll.dll` from disk and mapping it is unusual for a non-loader process
- Writing to `ntdll.dll`'s executable sections triggers EDRs with kernel-mode sensors
- Some EDRs actively monitor hook integrity and re-hook on modification attempts

### Evasion Approach: Per-Function Unhooking

Restoring only specific functions rather than the entire `.text` section - less noisy, but same detection surface.

### Detection

**Kernel-mode sensors are unaffected by user-mode unhooking.** Kernel callbacks (`PsSetCreateProcessNotifyRoutine`, minifilter driver) don't go through `ntdll.dll` and cannot be removed by user-mode unhooking.

**Sigma - unusual ntdll.dll file reads:**

```yaml
title: Suspicious ntdll.dll Read - Possible Unhooking
logsource:
    category: file_access
    product: windows
detection:
    selection:
        TargetFilename|endswith: '\ntdll.dll'   # Sigma file_access field (requires an EDR/ETW source; Sysmon does not log file reads)
    filter:
        Image|startswith:
            - 'C:\Windows\System32\'
            - 'C:\Windows\SysWOW64\'
    condition: selection and not filter
level: medium
```

**Sysmon Event 7 (ImageLoad):** Detect `ntdll.dll` being mapped in unusual contexts outside normal load paths.

<a id="syscall-abuse"></a>
## ⚔️ Syscall Abuse

### How It Works

Many Win32 APIs eventually reach kernel services through Native API/syscall paths, but not every API call is itself a syscall. For some operations, the user-mode stub in `ntdll.dll` loads a service number and executes the `syscall` instruction. Some EDR products hook selected stubs at this layer; coverage and additional telemetry vary by product and operation.

**Direct syscalls:** Some malware invokes system calls without using the usual `ntdll.dll` wrappers, which can avoid particular user-mode hooks. This does not bypass all EDR visibility; kernel telemetry, call-stack inspection, memory analysis, and behavior correlation may still detect it.

**Indirect syscalls:** Rather than executing the `syscall` instruction from their own code, an indirect syscall can execute an instruction located inside `ntdll.dll` after setting up a service number. This may evade a check that looks only at the syscall instruction's address, but it does not make the full call stack appear normal: return addresses can expose an anomalous jump from `ntdll.dll` to unrelated code. Stack-aware sensors may use that signal; visibility depends on the product and operation.

### What Makes This Detectable

**Call stack analysis:** For legitimate code, a call to `NtAllocateVirtualMemory` should have a stack tracing back through `ntdll.dll` → calling DLL → application. Direct syscalls produce a call stack originating in unusual memory (heap allocation, anonymous MEM_PRIVATE) - anomalous and detectable by EDRs with call stack inspection.

**Kernel ETW:** Kernel-level syscall auditing can detect anomalous patterns without relying on user-mode telemetry.

**Syscall number portability issues:** Tools hardcoding syscall numbers may behave incorrectly on different OS versions, producing detectable errors or crashes.

### Detection

Detection depends on the sensor signals a product collects. A user-mode sensor limited to selected `ntdll.dll` hooks can miss an operation that bypasses those stubs, but that does not establish that the endpoint is blind to direct syscalls. Products may also collect ETW or other behavioral telemetry; coverage is operation- and product-specific, and ETW-Threat Intelligence does not cover every syscall. Evaluate claims against the exact operation and signals tested rather than treating kernel-mode stack analysis as universally required or universally available.

**Defensive implication:** When evaluating EDR products, test specifically for direct/indirect syscall detection - ask vendors for documentation on how they handle this. It's a known gap in many user-mode-first products.

<a id="process-injection-overview"></a>
## ⚔️ Process Injection Overview

### What It Is

Process injection places and executes attacker code within another (often legitimate) process's memory space. The goal: run malicious code under a trusted process identity, evading process-based detections and inheriting the target process's permissions.

<a id="common-injection-variants-and-their-artifacts"></a>
### Common Injection Variants & Their Artifacts

**Classic VirtualAlloc + WriteProcessMemory + CreateRemoteThread**
The foundational injection method. Allocates memory in target, writes shellcode, spawns a thread to execute it. Generates the most telemetry and is the most heavily signatured - `CreateRemoteThread` on a foreign process is a loud signal.

**APC Injection**
Queues code execution via Asynchronous Procedure Calls on an existing thread. Executes when the thread enters an alertable wait state. *Early Bird* variant queues the APC into a freshly-created suspended process before it starts - stealthier because the thread never "normally" runs and the APC fires at startup.

**Thread Hijacking**
Opens an existing thread, suspends it, overwrites its instruction pointer to point at shellcode, then resumes. Avoids `CreateRemoteThread` but generates `NtGetContextThread`/`NtSetContextThread` calls on a foreign thread - detectable via process access monitoring.

**Process Hollowing**
Creates a legitimate process in suspended state, unmaps its memory, replaces it with a malicious PE, resumes. Externally looks like a legitimate process; internally executes malicious code. Sysmon Event 25 (ProcessTampering) is specifically designed to catch this.

**Module Stomping / DLL Stomping**
Loads a legitimate DLL into a process then overwrites its memory with shellcode. The shellcode appears to reside within a legitimate module - evades memory scanners that trust image-backed memory regions. Detectable via integrity checking of loaded module content vs. on-disk copy.

**Process Doppelgänging**
Uses NTFS transactions to write a payload, create a process from the transacted file, then roll back the transaction. The file technically never existed on disk. Complex and fragile; detectable via transaction handle anomalies.

**Reflective DLL Injection**
A DLL containing its own loader function (`ReflectiveLoader`). When called, it maps itself into memory, resolves imports, and executes - without any `LoadLibrary` call. Widely used by C2 frameworks. Leaves no entry in the process's module list, but PE headers exist in `MEM_PRIVATE` memory and are found by memory scanners.

### Detection

**API call sequences** - Most injection techniques involve recognizable sequences:
- `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread` (classic)
- `CreateProcess` (suspended) → `NtUnmapViewOfSection` → `VirtualAllocEx` → `ResumeThread` (hollowing)
- `QueueUserAPC` on a foreign process thread (APC injection)

**Memory region characteristics:**
- RWX memory (read-write-execute simultaneously) - almost never legitimate
- `MEM_PRIVATE` executable memory not backed by a file on disk
- PE headers appearing in heap-allocated regions

**Sysmon Event IDs:**
- **Event 8:** `CreateRemoteThread` - injecting a thread into another process
- **Event 10:** `ProcessAccess` - one process opening a handle to another (`GrantedAccess` shows the requested rights, e.g., memory read/write)
- **Event 25:** `ProcessTampering` - process hollowing indicator

```yaml
title: CreateRemoteThread into Non-Child Process
logsource:
    category: create_remote_thread
    product: windows
detection:
    selection:
        EventID: 8
    filter:
        SourceImage|contains:
            - '\svchost.exe'
            - '\werfault.exe'
            - '\MsMpEng.exe'
    condition: selection and not filter
level: high
tags:
    - attack.defense_evasion
    - attack.t1055

---

title: Suspicious Cross-Process Memory Write
logsource:
    category: process_access
    product: windows
detection:
    selection:
        EventID: 10
        # PROCESS_ALL_ACCESS: 0x1FFFFF on Vista and later (0x1F0FFF is the pre-Vista value)
        GrantedAccess:
            - '0x1FFFFF'
            - '0x1F0FFF'
    filter:
        SourceImage|contains:
            - '\MsMpEng.exe'
            - '\csrss.exe'
            - '\lsass.exe'
    condition: selection and not filter
level: medium
```

<a id="in-memory-execution"></a>
## 🗄️ In-Memory Execution

### What It Is

Executing code without writing a recognizable payload to disk - evades file-based AV and reduces forensic artifacts.

### Reflective DLL Loading

A DLL with its own `ReflectiveLoader` export that maps itself into memory without calling `LoadLibrary`. No file on disk, no module list entry. Commonly used by Cobalt Strike, Metasploit, and most commercial C2 frameworks.

**Detection:** Memory scanners (PE-sieve, Moneta) find PE headers in `MEM_PRIVATE` regions. Sysmon Event 7 won't fire (no `LoadLibrary` call), but module list integrity checking reveals the gap between what's listed and what's in memory.

### .NET Assembly Execution In Memory (execute-assembly)

.NET assemblies can be loaded and executed entirely from memory by hosting the CLR in a native process. C2 frameworks use this to run post-exploitation tools (Rubeus, Seatbelt, SharpHound) without writing them to disk.

**Detection:**
- ETW .NET CLR provider records assembly loads - visible if ETW is intact
- `clr.dll` or `clrjit.dll` loaded into processes that have no business hosting .NET (Sysmon Event 7)
- Behavioral anomaly: process hosting CLR for the first time with no prior .NET activity

### PowerShell Without powershell.exe

Hosting `System.Management.Automation.dll` in a custom process allows PowerShell command execution without launching `powershell.exe` - evades PowerShell-specific process monitoring.

**Detection:**
- `System.Management.Automation.dll` loaded into non-PowerShell processes (Sysmon Event 7)
- AMSI still fires if intact (the DLL still calls AMSI), so Script Block Logging still captures content
- Behavioral: process making PowerShell-typical API calls with an unexpected image path

<a id="sleep-obfuscation--memory-evasion"></a>
## ⚔️ Sleep Obfuscation & Memory Evasion

### The Problem (From Attacker's View)

When a C2 implant is sleeping between beacons, it sits in memory doing nothing. Memory scanners can scan all executable memory regions, find the shellcode, and match signatures. Sleep obfuscation makes the implant's memory unreadable during sleep.

### How It Works (Ekko / Foliage Pattern)

These techniques encrypt the implant's own memory region before sleeping:

1. Change memory protection from RX (execute) to RW (read-write, non-executable)
2. Encrypt the shellcode in place (XOR or AES)
3. Sleep
4. Decrypt the shellcode
5. Restore RX protection
6. Resume execution

During the sleep window: the shellcode region is RW with encrypted content - no signature can match, and the region is non-executable so behavior-based scanners ignore it.

### Stack Spoofing

A sleeping thread's call stack can be inspected by EDRs. If the top frame traces back to shellcode or anonymous memory, it's suspicious. Stack spoofing overwrites saved return addresses during sleep so the stack appears to originate from a normal Windows API call path.

### What Defenders Look For

**Memory permission transitions:** RX → RW → RX on `MEM_PRIVATE` memory in a short time window. Legitimate code almost never changes its own protections in this pattern.

**Timing correlation:** Permission changes that occur at predictable beacon-interval timing correlate with sleep obfuscation cycles.

**Snapshot-based scanning:** Scanners that run at random intervals (not predictable schedules) have a higher chance of catching the decrypted execution window.

**Thread call stack analysis at random intervals:** Catching the implant's thread in its active (decrypted) state rather than only during the protected sleep.

Sysmon cannot see these protection changes: Event ID 10 records process-handle access, not `VirtualProtect` calls. Hunting for RX → RW → RX transitions needs EDR or ETW telemetry, such as the Microsoft-Windows-Threat-Intelligence provider's protect-virtual-memory events, or memory scanners such as Moneta and PE-sieve (see the Windows Analysis Environment section below).

<a id="behavioral-evasion-techniques"></a>
## ⚔️ Behavioral Evasion Techniques

### Parent Process Spoofing

Windows process creation allows specifying a parent process handle via extended attributes. This lets malware make `cmd.exe` appear to have been spawned by `explorer.exe` (normal) rather than by the actual malicious parent.

**Detection:** Sysmon Event 1 and Security Event 4688 both record the spoofed parent, so they cannot reveal it on their own. Use ETW Microsoft-Windows-Kernel-Process process-start events, where the EventHeader ProcessId (the real creator) differs from ParentProcessID, or EDR telemetry that records the true creator.

```yaml
title: Mismatched Parent-Child Process Relationship
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        # Suspicious: cmd/powershell reporting Office app as parent
        ParentImage|contains:
            - '\winword.exe'
            - '\excel.exe'
            - '\outlook.exe'
        Image|contains:
            - '\powershell.exe'
            - '\cmd.exe'
            - '\wscript.exe'
            - '\mshta.exe'
    condition: selection
level: high
```

### Fork-and-Run / Spawnto Evasion

C2 frameworks (especially Cobalt Strike) traditionally spawn a new process to execute post-exploitation tasks, then kill it. The spawned process binary (`spawnto`) is configurable. Default values (`WerFault.exe`, `rundll32.exe`) are heavily signatured.

**Detection:** Alert on short-lived processes spawned by unusual parents. `WerFault.exe` appearing outside actual crash contexts, or `rundll32.exe` with no arguments, are classic tells. Behavioral analytics on process lifetime (processes that live < 5 seconds) are useful here.

### Token Impersonation & Manipulation

Windows security tokens determine a process's identity and privileges. Attackers steal tokens from other processes or create new ones to impersonate privileged accounts (SYSTEM, Domain Admin) or blend with expected process identity.

**Detection:**
- Event 4624 Logon Type 9 (NewCredentials) - token created from supplied credentials
- Sysmon Event 10 with `PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE` - token duplication pattern
- Process running under an identity inconsistent with its image path (e.g., `notepad.exe` running as SYSTEM)

### Command Line Obfuscation

Attackers obfuscate PowerShell and cmd.exe command lines to evade string-matching detection rules:
- Environment variable insertion: `%COMSPEC%` instead of `cmd.exe`
- String concatenation: `po`+`wer`+`shell`
- `^` character insertion in cmd.exe: `po^wer^shell`
- Encoded commands: `-EncodedCommand <base64>`
- Whitespace manipulation

**Detection:** Script Block Logging decodes obfuscated PowerShell before logging - so command-line obfuscation is often irrelevant if Script Block Logging is enabled. AMSI also sees the decoded content before execution. For cmd.exe obfuscation, process command line logging (Event 4688 with command line enabled) combined with regex detection:

```yaml
title: Suspicious PowerShell Encoded Command
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains:
            - '-enc '
            - '-EncodedCommand '
            - ' -ec '
    condition: selection
level: medium

---

title: PowerShell with Excessive String Concatenation
logsource:
    product: windows
    service: powershell
detection:
    selection:
        EventID: 4104
        ScriptBlockText|re: '(\+\s*["'']){4,}'   # '' is an escaped quote in YAML single-quoted strings
    condition: selection
level: low
```

<a id="detection-engineering-priorities"></a>
## 🚨 Detection Engineering Priorities

### Coverage Matrix

| Evasion Technique | Primary Detection | Backup Detection | EDR Dependency |
|---|---|---|---|
| Static obfuscation | Entropy analysis, sandbox detonation | Memory scanning post-execution | Low |
| Script-host tampering | Event 4104 may provide script context if enabled; it is not an AMSI-specific signal | Antimalware provider, process, memory, and policy telemetry | Correlate multiple sources; logging may be absent or incomplete |
| ETW patching | Kernel callback telemetry | Memory write to ntdll | High |
| API unhooking | Kernel callbacks (unaffected) | File read of ntdll.dll | High |
| Direct syscalls | Call stack analysis | Kernel ETW | High |
| Process injection | Sysmon 8/10, memory scanning | Behavioral analytics | Medium |
| Reflective DLL load | Memory scanner (PE in MEM_PRIVATE) | Module list gap | Medium |
| Sleep obfuscation | RX→RW→RX transitions, snapshot scan | Timing correlation | Medium |
| Parent spoofing | ETW Kernel-Process creator vs. ParentProcessID mismatch | EDR 'real parent' field | High |
| Token manipulation | Event 4624/4648, Sysmon 10 | Identity delta monitoring | Low |

### Tiered Alert Model

**Tier 1 - High confidence, alert immediately:**
- AMSI bypass strings in Script Block Log
- `CreateRemoteThread` into non-child processes from non-system binaries
- LSASS process access from non-security tools
- Sysmon Event 25 (ProcessTampering)
- `ntdll.dll` memory write from non-OS process

**Tier 2 - Medium confidence, investigate:**
- High-entropy PE from temp/user/AppData directories
- PowerShell encoded commands with outbound network connections
- `clr.dll` loaded into processes with no prior .NET history
- Short-lived processes (< 5 seconds) spawned from Office applications
- `MEM_PRIVATE` RX allocations exceeding 1MB in non-dev processes

**Tier 3 - Low confidence, trend and baseline:**
- Command line obfuscation patterns
- Unusual parent-child relationships without other indicators
- Processes with very few loaded modules making network connections

<a id="defensive-hardening"></a>
## 🛡️ Defensive Hardening

### EDR Selection Criteria

When evaluating EDR products, prioritize:
- **Kernel-mode driver** - resists user-mode unhooking
- **Call stack analysis** - detects direct/indirect syscalls
- **Memory scanning** - catches reflective loads and sleep-obfuscated implants
- **ETW-independent telemetry** - not solely reliant on patchable ETW providers
- **Behavioral ML** - catches novel evasions that signature rules miss

Ask vendors specifically: *How does your product detect direct syscalls? How does it handle ntdll unhooking?* Vague answers indicate user-mode-only architecture.

### Windows Security Feature Checklist

```powershell
# 1. Credential Guard - VBS-protected LSA, prevents most LSASS dumping
# Enable via GPO: Computer Config → Admin Templates → System → Device Guard

# 2. LSASS Protected Process Light (PPL) - 1 = enabled with UEFI lock when Secure Boot is on; 2 = enabled without UEFI lock (Windows 11 22H2+)
#    Use 2 while piloting. With 1 and Secure Boot, changing the registry back does not turn it off; Microsoft's LsaPplConfig.efi opt-out tool is needed.
#    LSA plug-ins that are not Microsoft-signed (some smart card and password-filter drivers) stop loading, so audit first.
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Type DWord -Value 2

# 3. Disable WDigest - prevents cleartext credentials in LSASS
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" `
    -Name "UseLogonCredential" -Value 0

# 4. Disable PowerShell v2 - removes AMSI downgrade path
#    (PowerShell 2.0 is removed from Windows 11 24H2 and Windows Server 2025 starting with the
#    August/September 2025 updates - KB5065506; this step still matters on older releases)
Disable-WindowsOptionalFeature -Online -FeatureName "MicrosoftWindowsPowerShellV2Root" -NoRestart

# 5. Enable PowerShell Script Block Logging
$psPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item $psPath -Force
Set-ItemProperty $psPath -Name "EnableScriptBlockLogging" -Value 1
Set-ItemProperty $psPath -Name "EnableScriptBlockInvocationLogging" -Value 1

# 6. Enable process creation command line logging
Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
    -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1

# 7. Attack Surface Reduction rules
$asr = @(
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a",  # Block Office child processes
    "3b576869-a4ec-4529-8536-b80a7769e899",  # Block Office apps from creating executable content
    "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",  # Block Office apps from injecting code into other processes
    "d1e49aac-8f56-4280-b9ba-993a6d77406c"   # Block PSExec/WMI process creation
)
# Start in audit mode, review events 1121/1122 in the Defender operational log, then change AuditMode to Enabled.
# Leave the PSExec/WMI rule off computers managed by Configuration Manager: Microsoft warns that its client relies heavily on WMI.
foreach ($id in $asr) {
    Add-MpPreference -AttackSurfaceReductionRules_Ids $id `
        -AttackSurfaceReductionRules_Actions AuditMode
}
```

### Audit Policy

```powershell
# Process creation + command line
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /set /subcategory:"Process Termination" /success:enable

# Privilege use
auditpol /set /subcategory:"Sensitive Privilege Use" /success:enable /failure:enable

# Kernel object access (LSASS)
auditpol /set /subcategory:"Kernel Object" /success:enable /failure:enable

# DPAPI (credential decryption activity)
auditpol /set /subcategory:"DPAPI Activity" /success:enable /failure:enable
```

### Sysmon Deployment

```xml
<!-- Key Sysmon config elements for evasion detection -->
<EventFiltering>
    <!-- Event 8: CreateRemoteThread -->
    <CreateRemoteThread onmatch="include">
        <TargetImage condition="is not">C:\Windows\system32\svchost.exe</TargetImage>
    </CreateRemoteThread>

    <!-- Event 10: ProcessAccess - LSASS and cross-process -->
    <ProcessAccess onmatch="include">
        <TargetImage condition="is">C:\Windows\system32\lsass.exe</TargetImage>
    </ProcessAccess>

    <!-- Event 7: ImageLoad - unsigned DLLs -->
    <ImageLoad onmatch="include">
        <Signed condition="is">false</Signed>
    </ImageLoad>

    <!-- Event 25: ProcessTampering - hollowing indicator -->
    <ProcessTampering onmatch="exclude" />  <!-- empty exclude = log all Event 25 -->
</EventFiltering>
```

Recommended configs:
- [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular)

<a id="purple-team-validation"></a>
## ✅ Purple Team Validation

Validate one detection at a time in a disposable, isolated test environment. Use a written test plan to select and pin a specific test definition, inspect its commands, prerequisites, expected telemetry, and cleanup steps, then obtain owner approval and record stop conditions.

Do not run a broad batch of AMSI bypass, process-injection, obfuscation, or credential-dumping tests from a generic command list. Prefer harmless vendor-provided test events or synthetic telemetry. After each approved validation, confirm expected alerts, restore the baseline, remove test artifacts, and document any collection gaps.

### After Each Test

- Did expected telemetry arrive at the collector, and was it complete?
- Which control generated the alert, and what evidence supported it?
- Were there false positives or collection gaps?
- Did cleanup restore the documented baseline?
- What remediation, owner, and due date were recorded?

<a id="analysis-environments--tooling-reference"></a>
## 🛠️ Analysis Environments & Tooling Reference

A complete analyst toolkit spans both platforms. The right tool depends on what you're analyzing and where.

### Windows Analysis Environment

**FLARE VM** - Mandiant's Windows-based malware analysis distribution. It installs a large collection of analysis tools into a Windows VM. Treat the exact package set as release/configuration dependent rather than promising a fixed tool count. For the full sandbox workflow (lab isolation, REMnux, behavior capture and reporting), see [Dynamic Malware Analysis](../ReverseEngineering/dynamic-malware-analysis.md).

Use only a disposable VM that meets the current upstream requirements. Take a clean snapshot first, keep the VM separated from production and personal data, and record the existing execution-policy state. Mandiant's installer requires an effective `Unrestricted` policy and may reboot while it runs. The example below pins and verifies the installer reviewed on November 28, 2026 instead of fetching mutable `main`.

```powershell
# Run in an elevated PowerShell prompt inside the disposable VM.
$flareCommit = '5dc321d336f2d1b0c77343bdfd8cd3ac01ba1b37'
$flareExpectedSha256 = '43de9aade1c0dcc5de81394b3ef07b608482f957f32139c5811d77dfc77ca775'
$flareInstaller = Join-Path $env:USERPROFILE 'Downloads\flare-vm-install.ps1'
$policyRecord = Join-Path $env:USERPROFILE 'Desktop\flare-vm-prior-policy.txt'

Get-ExecutionPolicy -Scope CurrentUser | Set-Content -LiteralPath $policyRecord
$flareUrl = "https://raw.githubusercontent.com/mandiant/flare-vm/$flareCommit/install.ps1"
Invoke-WebRequest -Uri $flareUrl -OutFile $flareInstaller
$flareActualSha256 = (Get-FileHash -LiteralPath $flareInstaller -Algorithm SHA256).Hash.ToLowerInvariant()
if ($flareActualSha256 -ne $flareExpectedSha256) {
    Remove-Item -LiteralPath $flareInstaller -Force
    throw "FLARE-VM installer hash mismatch; nothing was executed."
}

Unblock-File -LiteralPath $flareInstaller
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy Unrestricted -Force
& $flareInstaller
```

After FLARE-VM has completed all reboots and the installation has been validated, restore the recorded CurrentUser policy from an elevated PowerShell prompt:

```powershell
$policyRecord = Join-Path $env:USERPROFILE 'Desktop\flare-vm-prior-policy.txt'
$previousPolicy = Get-Content -LiteralPath $policyRecord -Raw
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy $previousPolicy.Trim() -Force
Remove-Item -LiteralPath $policyRecord -Force
```

Review the pinned script and the current [official FLARE-VM requirements](https://github.com/mandiant/flare-vm) before use. When intentionally updating the pin, obtain the new commit and SHA-256 independently and re-review the changed installer before replacing these values.

Key tools in FLARE-VM's default `config.xml` package list (the list changes over time; check the current `config.xml` in the official repo):

| Tool | Purpose |
|---|---|
| x64dbg / x32dbg | Windows debugger - step through malware execution |
| IDA Free / Ghidra | Disassembly and decompilation |
| PE-bear | PE file editor and viewer |
| CFF Explorer (Explorer Suite) | PE structure inspection |
| PEiD / Detect-It-Easy | Packer/compiler detection |
| Procmon | Real-time process/file/registry monitoring |
| System Informer (successor to Process Hacker) | Advanced process and memory viewer |
| Regshot | Registry snapshot diff - before/after malware run |
| Wireshark | Packet capture and analysis |
| FakeNet-NG | Simulated network for malware C2 interception |
| CyberChef | Data decoding - base64, XOR, gzip, hex, any combination |
| dnSpyEx (maintained dnSpy fork) | .NET assembly decompiler and debugger |
| de4dot-cex | .NET deobfuscator (de4dot fork) |

**Sysinternals Suite** - Microsoft's essential Windows analysis toolkit. Available at `https://live.sysinternals.com` or installable via winget.

```powershell
winget install Microsoft.Sysinternals.ProcessMonitor
winget install Microsoft.Sysinternals.ProcessExplorer
winget install Microsoft.Sysinternals.Autoruns
winget install Microsoft.Sysinternals.TCPView
winget install Microsoft.Sysinternals.Sysmon

# Or download the full suite
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/SysinternalsSuite.zip" -OutFile SysinternalsSuite.zip
Expand-Archive SysinternalsSuite.zip -DestinationPath C:\Tools\Sysinternals\
```

| Sysinternals Tool | What It Shows | Evasion Relevance |
|---|---|---|
| **Process Explorer** | Full process tree, DLLs loaded, handles, strings | Spot injected DLLs, hollow processes, unsigned modules |
| **Process Monitor** | Real-time file, registry, network, process events | Catch payload drops, registry persistence, C2 callbacks |
| **Autoruns** | Everything that runs at startup, all persistence locations | Find persistence mechanisms across 20+ autostart locations |
| **TCPView** | Live network connections per process | Identify C2 beacons, unusual outbound connections |
| **VMMap** | Detailed virtual memory map of a process | Spot MEM_PRIVATE executable regions, injected code |
| **Handle** | Open handles per process | Find suspicious cross-process handle ownership |
| **Strings** | Extract printable strings from binaries | Quick triage - find C2 domains, function names, paths |
| **Sigcheck** | Verify code signing on executables | Find unsigned or fake-signed binaries |

**PE-sieve** (Windows) - Scan running processes for injected code, hollowing, and reflective loads:

```powershell
# Download PE-sieve
Invoke-WebRequest -Uri "https://github.com/hasherezade/pe-sieve/releases/latest/download/pe-sieve64.exe" -OutFile pe-sieve64.exe

# Scan a specific process
.\pe-sieve64.exe /pid 4892

# Scan all processes
Get-Process | ForEach-Object {
    .\pe-sieve64.exe /pid $_.Id /quiet
}

# Select the dump mode for saved artifacts (/dmode 3 = realigned raw; there is no /dump switch)
.\pe-sieve64.exe /pid 4892 /dmode 3

# Output interpretation:
# [*] Found: 1 modified module(s)
# INJECTED: virtual address 0x1F4000000 - shellcode or reflective DLL
# PE file (reflective) - PE header in private memory, not in module list
# Image replaced  - process hollowing detected
```

**Moneta** (Windows) - In-memory IOC scanner, finds anomalous memory regions:

```powershell
# Download from https://github.com/forrest-orr/moneta
.\Moneta64.exe -m ioc -p 4892     # Scan specific PID
.\Moneta64.exe -m ioc -p *          # Scan all processes (-p is required)
.\Moneta64.exe -m ioc -p 4892 -d   # Dump selected memory to disk after the scan

# What it flags:
# MEM_PRIVATE executable regions not backed by a file
# PE headers in unexpected locations
# Threads with start addresses in anomalous memory
```

**CyberChef** (Windows/Linux/Web) - The Swiss army knife for decoding obfuscated content. Runs in browser at `https://gchq.github.io/CyberChef/` or as a local install.

```
# Common recipes for malware analysis:

# Decode PowerShell encoded command
From Base64 → Decode text (UTF-16LE)

# Decode a base64+gzip payload (common PowerShell cradle)
From Base64 → Gunzip → Extract strings

# XOR decode with known key
XOR (key: 0x41, scheme: Standard)

# Decode obfuscated JavaScript
JavaScript Beautify → Extract URLs

# Detect and decode multiple layers automatically
"Magic" operation - detects encoding and applies appropriate decoding

# Decode a hex-encoded shellcode blob
From Hex → Disassemble x86 (32-bit or 64-bit)
```

**Windows Sandbox** - Built-in lightweight VM for quick behavioral detonation, no setup required:

```powershell
# Enable Windows Sandbox (requires Windows 10/11 Pro or Enterprise)
Enable-WindowsOptionalFeature -FeatureName "Containers-DisposableClientVM" -Online -NoRestart

# Networking is ON by default, so malware in the sandbox can reach your LAN and the internet.
# Save this as analysis.wsb and open that file instead of using the Start Menu entry:
#   <Configuration>
#     <Networking>Disable</Networking>
#     <vGPU>Disable</vGPU>
#   </Configuration>
# Drop suspicious file in, run it, observe behavior. Do not map host folders into it.
# Sandbox is fully disposable - wiped on close
# Limitation: no persistence across sessions, limited network visibility
```

**Regshot** (Windows) - Take a registry/filesystem snapshot before and after running a suspicious binary to see exactly what changed:

```text
1. Open Regshot, click "1st shot" → scans registry + optional filesystem
2. Run the suspicious binary
3. Click "2nd shot"
4. Click "Compare" → generates a report of all additions, deletions, modifications
# Reveals: persistence keys, dropped files, service creation, scheduled tasks
```

---

### Linux Analysis Environment

**REMnux** - The Linux counterpart to FLARE VM. A Ubuntu-based distro packed with malware analysis tools. Use alongside FLARE VM for cross-platform analysis pipelines.

```bash
# Install REMnux on Ubuntu 24.04 (converts existing install)
curl -O https://REMnux.org/remnux
sha256sum remnux   # compare with the hash published at docs.remnux.org before running
chmod +x remnux && sudo mv remnux /usr/local/bin
sudo remnux install

# Or use the pre-built virtual appliance (OVA) — see:
# https://docs.remnux.org
```

Key REMnux tools:

| Tool | Purpose |
|---|---|
| Volatility 3 | Memory forensics - analyze RAM dumps |
| YARA | Pattern matching across files and memory |
| radare2 / Cutter | Disassembly and reverse engineering |
| Ghidra | NSA decompiler (also on Windows) |
| pestudio | PE file static analysis |
| ssdeep | Fuzzy hashing - find similar malware samples |
| exiftool | Metadata extraction from files |
| binwalk | Firmware and binary analysis, extract embedded files |
| oledump | Analyze malicious Office documents |
| pdfid / pdf-parser | Analyze malicious PDFs |
| vmonkey | VBA macro emulator for Office documents |
| NetworkMiner | PCAP analysis, extracts files transferred over network |
| Wireshark / tshark | Packet capture and analysis |
| FakeNet-NG | Linux version - intercept malware C2 traffic |
| inetsim | Simulate internet services for malware analysis |

**Volatility 3** (Linux/Windows/macOS) - Memory forensics framework. Analyze RAM dumps to find injected code, hidden processes, network connections, and credentials:

```bash
# Install
pip3 install volatility3

# Or clone
git clone https://github.com/volatilityfoundation/volatility3.git
cd volatility3 && pip3 install -r requirements.txt

# Identify OS profile from dump
python3 vol.py -f memory.dmp windows.info

# List processes (catches hidden processes via different methods)
python3 vol.py -f memory.dmp windows.pslist      # Standard process list
python3 vol.py -f memory.dmp windows.pstree      # Process tree with parent-child
python3 vol.py -f memory.dmp windows.psscan      # Scan memory for EPROCESS blocks (finds hidden)

# Review suspicious virtual address descriptors (VADs); results need context.
python3 vol.py -f memory.dmp windows.malware.malfind   # Heuristic findings; not proof of injection (older releases: windows.malfind)

# Network connections
python3 vol.py -f memory.dmp windows.netstat     # Active connections at time of capture
python3 vol.py -f memory.dmp windows.netscan     # Scan for connection structures (finds closed connections too)

# DLLs loaded per process
python3 vol.py -f memory.dmp windows.dlllist --pid 4892

# Dump a suspicious process's memory for further analysis
python3 vol.py -f memory.dmp windows.memmap --pid 4892 --dump

# Recover file contents cached in memory for a selected process.
# This is not a general extractor for reflective or arbitrary memory-loaded code.
python3 vol.py -f memory.dmp windows.dumpfiles --pid 4892

# Detect process hollowing
python3 vol.py -f memory.dmp windows.malware.hollowprocesses

# Volatility 3 does ship LSA-secret/hash plugins: windows.registry.lsadump and
# windows.registry.hashdump (the old windows.lsadump / windows.hashdump names are deprecated
# aliases slated for removal after 2026-09-25; confirm with `vol.py -h`). Their output is highly sensitive -
# protect it under your incident-response evidence policy.

# Volatility malfind output interpretation:
# Process: svchost.exe  PID: 4892  Address: 0x1F4000000
# Vad Tag: VadS  Protection: PAGE_EXECUTE_READWRITE   ← RWX = suspicious
# 4d 5a 90 00 ...                                     ← MZ header = PE in memory
```

**AVML** - Linux memory acquisition tool (Microsoft):

```bash
# Acquire memory from a live Linux system
wget https://github.com/microsoft/avml/releases/latest/download/avml
chmod +x avml
sudo ./avml /tmp/memory.lime

# Then analyze with Volatility
python3 vol.py -f /tmp/memory.lime linux.pslist
```

**Cutter / rizin** (Linux/Windows/macOS) - Open-source GUI reverse engineering platform, Rizin-based:

```bash
# Install on Linux (no official snap; use the release AppImage or Flathub re.rizin.cutter)
flatpak install flathub re.rizin.cutter

# Install rizin CLI
git clone https://github.com/rizinorg/rizin
cd rizin && meson build && ninja -C build && sudo ninja -C build install

# Quick static analysis of suspicious binary
rizin -A suspicious.exe   # Analyze and auto-identify functions
[0x00401000]> afl          # List all functions
[0x00401000]> pdf @ main   # Disassemble main function
[0x00401000]> iz           # List strings
[0x00401000]> ii           # List imports
```

**pwndbg / peda** (Linux) - GDB extensions that add malware/exploit analysis capabilities:

```bash
# Install pwndbg
git clone https://github.com/pwndbg/pwndbg
cd pwndbg && ./setup.sh

# Useful for stepping through Linux malware or shellcode
gdb ./suspicious_binary
# pwndbg adds: heap visualization, ROP chain search, memory search,
# register highlighting, backtrace enhancement
```

**CAPE Sandbox** (Linux-hosted) - Open-source automated malware analysis platform, self-hosted:

```bash
# CAPE runs on Ubuntu and provides behavioral analysis, memory dumps,
# config extraction for known malware families (Cobalt Strike, Emotet, etc.)
# https://github.com/kevoreilly/CAPEv2

# Key capability: automatically extracts C2 configs from unpacked malware
# Config-extractor coverage depends on the parsers shipped with your CAPE release
```

---

### Cross-Platform Tools

These run natively on both Windows and Linux:

| Tool | Windows | Linux | Purpose |
|---|---|---|---|
| **Ghidra** | `ghidraRun.bat` | `./ghidraRun` | NSA decompiler, full RE suite |
| **Wireshark** | GUI installer | `apt install wireshark` | PCAP analysis |
| **CyberChef** | Browser / Electron | Browser / Node | Encoding/decoding Swiss army knife |
| **YARA** | `yara64.exe` | `apt install yara` | Pattern matching |
| **Volatility 3** | `python vol.py` | `python3 vol.py` | Memory forensics |
| **Sigma** | `sigma-cli` (pySigma; `pipx install sigma-cli`) | `sigma-cli` (pySigma) | Detection rule format (legacy `sigmac` is deprecated) |
| **Atomic Red Team** | PowerShell module | Bash executor | Purple team testing |
| **NetExec (`nxc`)** | `pipx install git+https://github.com/Pennyw0rth/NetExec` | `apt install netexec` | SMB/AD lateral movement testing (maintained successor to the archived CrackMapExec) |
| **Impacket** | `pip install impacket` | `pip3 install impacket` | Windows protocol toolkit |
| **Hashcat** | `hashcat.exe` | `hashcat` | Password/hash cracking |
| **VECTR** | Docker (Windows) | Docker Compose | Purple team tracking |

---

### Choosing The Right Environment

```text
Analyzing a Windows binary?
  → Start on Windows: FLARE VM + x64dbg + Process Monitor + PE-sieve
  → Static analysis: Ghidra or IDA (both platforms)
  → Memory forensics: Volatility 3 (either platform, Windows symbols needed)

Analyzing a Linux ELF binary?
  → REMnux + pwndbg + rizin/Cutter
  → Dynamic: ltrace/strace + gdb + pwndbg

Decoding obfuscated scripts/payloads?
  → CyberChef (any platform, browser-based)
  → PowerShell payloads: Windows with Script Block Logging enabled + CyberChef

Full behavioral sandbox?
  → Windows malware: Windows Sandbox (quick) or CAPE (thorough)
  → Linux malware: CAPE on Ubuntu or manual REMnux + inetsim

Memory forensics on acquired dump?
  → Volatility 3 on Linux (faster) or Windows (same result)
  → pe-sieve for targeted process scan (Windows only)
  → Moneta for full process memory sweep (Windows only)
```

<a id="references"></a>
## 📚 References

- [Bitdefender: What Is Native API Abuse?](https://techzone.bitdefender.com/en/tech-explainers/what-is-native-api-abuse.html) — syscall-address and call-stack detection signals and their limits.
- [Elastic: A Taxonomy of Endpoint Security Detection Bypasses](https://www.elastic.co/blog/edr-bypass-taxonomy) — user-mode hooks, kernel callbacks and ETW coverage.

- [MITRE ATT&CK: Stealth (TA0005, formerly Defense Evasion)](https://attack.mitre.org/tactics/TA0005/) · [Defense Impairment (TA0112)](https://attack.mitre.org/tactics/TA0112/), split in ATT&CK v19 (April 2026)
- [PE-sieve - memory scanner](https://github.com/hasherezade/pe-sieve)
- [Moneta - in-memory IOC scanner](https://github.com/forrest-orr/moneta)
- [FLARE VM - Windows malware analysis distro](https://github.com/mandiant/flare-vm)
- [REMnux - Linux malware analysis distro](https://remnux.org/)
- [Volatility 3](https://github.com/volatilityfoundation/volatility3) · [release notes](https://github.com/volatilityfoundation/volatility3/releases) (plugin names can move between categories; check the installed release)
- [CyberChef](https://gchq.github.io/CyberChef/)
- [Sysinternals Suite](https://learn.microsoft.com/en-us/sysinternals/)
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra/)
- [Cutter / rizin](https://cutter.re/)
- [CAPE Sandbox](https://github.com/kevoreilly/CAPEv2)
- [Elastic: Detecting Evasion with Memory Signatures](https://www.elastic.co/security-labs/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [VECTR Purple Team Platform](https://vectr.io/)
- [Sysmon Config (SwiftOnSecurity)](https://github.com/SwiftOnSecurity/sysmon-config)
- [Sysmon-Modular (olafhartong)](https://github.com/olafhartong/sysmon-modular)
- [hasherezade malware analysis blog](https://hshrzd.wordpress.com/)
- [Windows Security Baselines (Microsoft)](https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-security-configuration-framework/windows-security-baselines)
- [Red Canary Threat Detection Report](https://redcanary.com/threat-detection-report/)
- [Sigma Rules Repository](https://github.com/SigmaHQ/sigma)

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Tradecraft section index
- [c2-frameworks.md](c2-frameworks.md) - C2 frameworks that deploy evasion techniques
- [lolbins-lolbas.md](lolbins-lolbas.md) - LOLBins used to bypass application control
- [../Checklists/Defense-Evasion.md](../Checklists/Defense-Evasion.md) - Defense evasion technique checklist
- [../AI/offensive_ai.md](../AI/offensive_ai.md) - AI-augmented evasion research
- [Evasion Engineering — Defensive Analysis](./evasion.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
