# Codebase Clean Code & Conventions Review

This document serves as a comprehensive review of the "Clean Code" practices within the current Zig 0.16.0 Stealthy Loader project, and explicitly extracts all coding conventions and stealth paradigms used across the codebase.

## 1. Clean Code Evaluation

Overall, the codebase exhibits high standards of clean code, specifically tailored to the constraints of Malware Development in Zig 0.16.0:

*   **Separation of Concerns:** The project is modularized exceptionally well. The logic is divided into `core` (injection, execution), `evasion` (sandbox/VM checks), `network` (C2 communication), `definitions` (Windows internals), and `storage` (encryption).
*   **Minimalist Functions:** Functions like `smartInject`, `moduleStomping`, and `sendHavocRequest` are kept small and focused.
*   **Explicit Error Handling:** Error unions (`!T`) are strictly enforced. The use of `catch` blocks to gracefully degrade or retry (especially in the `FetchTask` and `sendHavocRequest` loops) prevents the agent from unexpectedly crashing.
*   **Resource Management (RAII):** The codebase strictly adheres to Zig's `defer` and `errdefer` patterns for freeing memory (`allocator.free(buffer)`) and closing system handles (`pClose(hSession)`).
*   **No Standard OS Lib Reliance:** By manually defining Windows structures (PEB, TEB, Context) and not relying on `std.os.windows`, the project successfully limits its binary footprint and reduces suspicious imports.

---

## 2. Extracted Coding Conventions (The "Stealthy Zig" Standard)

Based on the codebase review, the following conventions are strictly implemented and must be followed for any future additions:

### 2.1 Naming & Formatting
*   **Functions:** `camelCase` (e.g., `resolveAPI`, `smartInject`, `callSyscall`).
*   **Variables & Parameters:** `snake_case` (e.g., `target_pid`, `h_process`, `b64_data`).
*   **Constants & Global Configs:** `UPPER_CASE` (e.g., `CACHE_SIZE`, `C2_HOST`).
*   **Native Structs/Enums:** `PascalCase` (e.g., `TaskPacket`, `TaskId`).
*   **Windows Definitions:** `UPPER_CASE` for both types and aliases (e.g., `IMAGE_DOS_HEADER`, `HANDLE`, `DWORD`).

### 2.2 Memory Allocation Strategy
*   **No Implicit Allocation:** All allocations require an explicit `std.mem.Allocator`.
*   **Task Loops (Transient Memory):** Use `std.heap.ArenaAllocator` scoped to the `while` loop (e.g., in `agent.zig` task loop). The arena is `deinit()` and re-initialized at the start of each iteration to prevent memory leaks over long-running C2 sessions.
*   **Global/Persistent Buffers:** Use `std.heap.page_allocator` (e.g., initializing `network.havoc.init_havoc`).

### 2.3 Stealth & Evasion Paradigms (CRITICAL)
*   **Dynamic API Resolution:** **Never** use IAT for Windows APIs. Always use `resolver.resolveAPI(dll_hash, func_hash)`.
*   **Indirect Syscalls:** For NTAPIs, use `syscalls.callSyscall(...)` which dynamically extracts the SSN from `ntdll.dll` (HalosGate pattern) and jumps to a clean syscall gadget in memory.
*   **Compile-Time String Obfuscation:** Any sensitive string (DLL names, APIs) must be obfuscated using `comptime storage.crypto.obf_xor(...)` and deobfuscated inline at runtime using `storage.crypto.deobf(...)`.
*   **Runtime String Stomping:** If a decrypted string is held in a buffer, use the `withDecryptedString` helper or manually zero out (`@memset(&buffer, 0)`) the memory immediately after use.
*   **Silent Panics:** A custom `panic` handler is implemented to call `ExitProcess(1)` directly. This suppresses the default Windows crash dialogs.

### 2.4 Control Flow & Error Propagation
*   **No Silent Nulls on API Calls:** When a critical Windows API fails to resolve, use `orelse return error.ApiResolutionFailed` or `orelse return` to gracefully exit the current context rather than panic.
*   **Type Coercion for Syscalls:** When wrapping `callSyscall`, utilize Zig's `inline for` and `@typeInfo` to automatically coerce Zig types (enums, bools, pointers) into `usize` arguments for the assembly stub.

### 2.5 Security in Data Transmission
*   **Base64 Output:** All arbitrary data extracted from the target (e.g., process lists, command outputs) must be Base64 encoded before being appended to the JSON tasking payload.

## 3. Summary & Recommendation

The codebase is highly optimized for its purpose. The strict adherence to explicit memory handling and custom low-level Windows definitions ensures both the performance benefits of Zig and the evasion requirements of a modern malware loader.

**Recommendation: APPROVED.** The project conforms to the established rules in `../CONVENTIONS.md` and `../zig-reference.md`. No critical clean code violations were found.