# Spec: Advanced Surveillance via Module Stomping

**Date:** 2026-05-13
**Status:** Approved
**Topic:** Stealthy surveillance (Screen Capture & Keylogger) implementation using Module Stomping, Indirect Syscalls, and Stack Spoofing.

## 1. Overview
The goal is to implement a highly stealthy surveillance module that resides in a legitimate system process (`explorer.exe`) to capture screenshots and log keys. By using Module Stomping, we avoid creating private executable memory regions, which are primary targets for EDR scanners.

## 2. Architecture & Components

### 2.1 Surveillance Payload (Shellcode PIC)
- **Source:** `src/core/spy.zig` refactored to be Position-Independent Code (PIC).
- **Behavior:** 
    - Self-resolves all required Windows APIs by walking the PEB (Process Environment Block).
    - No Import Address Table (IAT).
    - Minimal strings, obfuscated where necessary.
- **Output:** A raw binary blob to be injected.

### 2.2 Target Discovery
- **Logic:** Iterate through running processes using `src/core/processes.zig`.
- **Target:** `explorer.exe` (Primary) due to its high uptime and inherent GUI/GDI activity.

### 2.3 Injection Mechanics: Module Stomping
- **Decoy DLL:** Force `explorer.exe` to load a non-critical system DLL (e.g., `winspool.drv`, `xpsservices.dll`).
- **Memory Operation:**
    1. Identify the base address of the decoy DLL in the target process.
    2. Change memory protection of the `.text` section to `RW` (Read/Write) using Indirect Syscalls (`NtProtectVirtualMemory`).
    3. Overwrite the decoy's code with the Surveillance Shellcode.
    4. Restore protection to `RX` (Read/Execute).

### 2.4 Execution: Proxy Call / Callback Hijacking
- **Method:** Avoid `CreateRemoteThread`.
- **Technique:**
    - **APC Injection:** Use `NtQueueApcThread` to queue an Asynchronous Procedure Call to the stomped address in an existing thread.
    - **Thread Context Hijacking:** (Backup) Suspend a thread, update `RIP` to the payload, and resume.

### 2.5 Evasion: Stack Spoofing & Indirect Syscalls
- **Stack Spoofing:** Implement a Zig/ASM module to forge the Call Stack. When the shellcode calls APIs (e.g., `WriteFile`, `BitBlt`), the stack will appear to originate from legitimate Windows libraries.
- **Indirect Syscalls:** All memory allocations and thread manipulations in the Loader will use the existing `Halo's Gate` implementation in `src/core/syscalls.zig` to bypass user-mode hooks in `ntdll.dll`.

## 3. Implementation Phases

1. **Refactor Spy Module:** Convert `src/core/spy.zig` into a PIC-compatible format.
2. **Implement Stack Spoofer:** Add ASM-backed stack manipulation to `src/evasion/behavior.zig`.
3. **Enhance Injector:** Add Module Stomping and Callback Execution logic to `src/core/injector.zig`.
4. **Integration:** Update the main loader logic to coordinate discovery, stomping, and execution.

## 4. Success Criteria
- Surveillance module executes inside `explorer.exe`.
- No `MEM_PRIVATE` regions with `X` permissions are created.
- Call Stack of the surveillance thread appears legitimate under debugger/EDR analysis.
- Screenshot and keylog data are successfully captured and stored/exfiltrated.
