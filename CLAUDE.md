# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Documentation Map

- `CONVENTIONS.md` — single source of truth for coding standards (naming, allocators, errors, stealth, build, module boundaries)
- `docs/zig-reference.md` — Zig 0.16.0 language reference (I/O model, allocators, low-level features)
- `docs/notes/techniques.md` — technical notes & debugging log (injection, stack spoofing, COFF, steganography)
- `docs/notes/clean-code-review.md` — clean-code review snapshot (historical)
- `docs/roadmap.md` — four-stage learning path
- `docs/diagrams/*.dot` — architecture and execution graphs (Graphviz sources; render with `dot -Tpng`)

## Project Overview

This is a **Red-Team Malware Development Learning Path** built with Zig 0.16.0, focused on stealthy loaders and evasion techniques research. The codebase is structured as an educational framework for understanding offensive security concepts from both attacker and defender perspectives.

**Core Technologies**: Direct Syscalls, API Hashing, Binary Jigsaw Obfuscation, Multi-layered Encryption

**Learning Methodology**: Each technique follows a dual-perspective approach (Offensive implementation → Defensive analysis → Bypass refinement)

## Build Commands

### Standard Build
```bash
# Build both agent DLL and injection test
zig build

# Build and test agent DLL
zig build check-agent

# Run unit tests  
zig build test
```

### Build Options
```powershell
# Point the agent at your own teamserver (baked in at build time, never in source)
zig build -Dc2-host=10.10.14.7

# Build the stack-spoofing verification tool
zig build stack-verify
```

The C2 host is a build option (`-Dc2-host`), read through `src/config.zig`. Never
hardcode a host, username or IP in source again.

### Testing
- **Unit Tests**: `zig build test` (runs every test root listed in `build.zig`:
  `src/root.zig`, `src/analyser/{crawler,graph,scanner,scanner_call,scanner_definitions}_test.zig`)
- **Integration Tests**: `zig build check-agent` (executes test.ps1 PowerShell script)
- **Manual Testing**: Run `test.ps1` directly in PowerShell with Bypass policy

## Architecture

The codebase follows a modular architecture organized by functionality:

- **`src/root.zig`**: Main entry point that exports all modules
- **`src/common.zig`**: Shared utilities, Windows API bindings, debug helpers
- **`src/definitions/`**: Windows API function definitions and type structures
- **`src/resolver.zig`**: Runtime API resolution via PEB traversal and hashing (exported as `api.resolver`)
- **`src/config.zig`**: Build-time configuration (C2 host, reported identity)
- **`src/analyser/`**: Source scanners (imports, calls, definitions) and the code graph
- **`stack_verify.zig`**: Standalone tool that prints the synthetic stack (not a unit test)
- **`src/core/`**: Core functionality (syscalls, injection, COFF loading, process manipulation)
- **`src/evasion/`**: Environmental and behavioral evasion techniques
- **`src/network/`**: C2 communication protocols (Havoc framework integration)
- **`src/storage/`**: Encryption and steganography utilities

### Key Patterns

**Silent Main Pattern**: Entry points use no-parameter functions to minimize binary footprint and avoid string leakage from std.process.Init.

**Direct Syscalls**: System calls are executed via assembly stubs in `src/core/syscall_stub.S` with dynamically extracted System Service Numbers (SSN).

**Memory Management**: Explicit allocation using various allocators (GPA for safety, Arena for temporary data, PageAllocator for shellcode buffers) as detailed in `docs/zig-reference.md`.

## Development Context

### Learning Path Structure
The project follows a structured progression documented in `docs/roadmap.md`:
- Stage 1: WinAPI Basics
- Stage 2: Static Evasion (encryption, obfuscation)
- Stage 3: Dynamic Evasion (API hashing)
- Stage 4: Syscall Evasion (direct system calls)
- Future: Process injection, advanced syscalls, anti-analysis

### Development Environment
- **Platform**: Windows 10/11 x64 (WSL2 for development)
- **Language**: Zig 0.16.0 (specific version - APIs differ from modern Zig)
- **Target**: x86_64-windows only
- **Analysis Tools**: Ghidra, x64dbg, PE-bear, Process Hacker

### Critical Zig 0.16.0 Specifics
- Use `std.process.Init` patterns carefully (avoid string leakage)
- Windows API requires `callconv(WINAPI)` calling convention
- Manual DLL side-loading needed for non-preloaded DLLs
- Memory management requires explicit allocator handling
- See `docs/zig-reference.md` for comprehensive language reference

## Testing Strategy

The codebase uses a dual testing approach:
1. **Unit Tests**: Zig-native tests in src files for verifying individual components
2. **Integration Tests**: PowerShell scripts (`test.ps1`) for end-to-end agent functionality

When implementing new features, ensure both test layers pass before considering the feature complete.

---

## Behavioral Guidelines

**Tradeoff:** These guidelines bias toward caution over speed. For trivial tasks, use judgment.

### 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them - don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

### 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

### 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it - don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

### 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

Transform tasks into verifiable goals:
- "Add validation" → "Write tests for invalid inputs, then make them pass"
- "Fix the bug" → "Write a test that reproduces it, then make them pass"
- "Refactor X" → "Ensure tests pass before and after"

For multi-step tasks, state a brief plan:
```
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

---

**These guidelines are working if:** fewer unnecessary changes in diffs, fewer rewrites due to overcomplication, and clarifying questions come before implementation rather than after mistakes.