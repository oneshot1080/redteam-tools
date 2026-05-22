# Definitions Reorganization Design

**Date:** 2026-05-14  
**Status:** Design Complete  
**Next Step:** Implementation Plan

## Overview

This design reorganizes the monolithic `src/api/definitions.zig` file into a structured, modular system located in `/src/definitions/` with separate files for each Windows DLL and utility categories. The reorganization maintains backward compatibility with existing code patterns while improving maintainability and discoverability.

## Goals

1. **Modular Organization:** Separate Windows API definitions by DLL and functional category
2. **Maintain Compatibility:** Keep existing `defs.X` usage patterns throughout codebase  
3. **Improve Maintainability:** Make it easier to find and update specific definitions
4. **Clear Dependencies:** Establish predictable import patterns and module relationships
5. **Scalability:** Support easy addition of new Windows APIs and definitions

## Architecture

### Directory Structure

```
src/definitions/
├── definitions.zig              # Main entry point (re-exports all modules)
├── KERNEL32.zig                 # Kernel32.dll API definitions
├── NTDLL.zig                    # Ntdll.dll API definitions
├── USER32.zig                   # User32.dll API definitions
├── GDI32.zig                    # Gdi32.dll API definitions
├── WINHTTP.zig                  # Winhttp.dll API definitions
├── SHELL32.zig                  # Shell32.dll API definitions
├── ADVAPI32.zig                 # Advapi32.dll API definitions
├── HASHES.zig                   # Function hashes organized by DLL
├── CONSTANTS.zig                 # Windows constants by category
├── PROCESS.zig                  # Process information structures
├── PEB.zig                      # PEB and loader structures
├── PE.zig                       # PE file format structures
└── UNWIND.zig                   # Win64 unwind metadata structures
```

### Module Content Organization

**DLL Modules** (KERNEL32.zig, NTDLL.zig, etc.) contain:
- DLL-specific constants (memory flags, heap flags, process flags)
- DLL-specific structures and handle types
- Function pointer type definitions for that DLL's APIs
- Function prototypes using those types
- Import references to necessary utility modules

**Utility Modules** contain:
- `HASHES.zig`: All function hashes organized by DLL sections
- `CONSTANTS.zig`: Shared Windows constants organized by functional categories (MEMORY, PAGE_PROTECTION, SYSTEM_INFO_CLASSES, etc.)
- `PROCESS.zig`: Process information structures (SYSTEM_PROCESS_INFORMATION, SystemProcessInformation, etc.)
- `PEB.zig`: PEB structures, loader structures, UNICODE_STRING, LIST_ENTRY
- `PE.zig`: PE file format structures (IMAGE_DOS_HEADER, IMAGE_NT_HEADERS64, IMAGE_EXPORT_DIRECTORY, etc.)
- `UNWIND.zig`: Win64 unwind structures and constants (RUNTIME_FUNCTION, UNWIND_INFO, unwind operation codes)

**Main Entry Point** (`definitions.zig`) imports and re-exports:
```zig
// Re-export DLL modules
pub const KERNEL32 = @import("KERNEL32.zig");
pub const NTDLL = @import("NTDLL.zig");
pub const USER32 = @import("USER32.zig");
pub const GDI32 = @import("GDI32.zig");
pub const WINHTTP = @import("WINHTTP.zig");
pub const SHELL32 = @import("SHELL32.zig");
pub const ADVAPI32 = @import("ADVAPI32.zig");

// Re-export utility modules
pub const HASHES = @import("HASHES.zig");
pub const CONSTANTS = @import("CONSTANTS.zig");
pub const PROCESS = @import("PROCESS.zig");
pub const PEB = @import("PEB.zig");
pub const PE = @import("PE.zig");
pub const UNWIND = @import("UNWIND.zig");
```

### Import Structure & Dependencies

**Import Pattern:**
```zig
// In core modules and other files
const defs = @import("../definitions");

// Usage examples
const p_info: *defs.PROCESS.SYSTEM_PROCESS_INFORMATION = @ptrCast(...);
const mem_flags = defs.CONSTANTS.MEM_COMMIT | defs.CONSTANTS.MEM_RESERVE;
const peb = defs.PEB.PEB{...};
const alloc_fn: defs.KERNEL32.V_ALLOC = @ptrCast(...);
```

**Dependency Rules:**
- DLL modules import from: `common.zig`, utility modules they need
- Utility modules import from: `common.zig`, other utility modules when needed
- `resolver.zig` imports from: `HASHES.zig`, `PEB.zig`, `PE.zig`
- Core modules import from: specific DLL modules they use, utility modules they need
- **No circular dependencies:** Utility modules are leaf nodes; DLL modules don't depend on other DLL modules

## Migration Strategy

### Phase 1: Create New Structure
1. Create `/src/definitions/` directory with all new module files
2. Populate each module with appropriate content from current `src/api/definitions.zig`
3. Create `/src/definitions/definitions.zig` as main entry point that re-exports everything
4. Update `src/root.zig` to export the new definitions module

### Phase 2: Update Imports Incrementally
1. Start with core modules (syscalls.zig, injector.zig, processes.zig)
2. Replace `const api = @import("../root.zig");` with `const defs = @import("../definitions");`
3. Replace `api.defs.` with `defs.` throughout each file
4. Test each module individually after update with `zig build test`

### Phase 3: Update Remaining Modules
1. Update evasion modules (environmental.zig, behavior.zig)
2. Update network modules (client.zig, havoc.zig)  
3. Update storage modules (crypto.zig, stegano.zig)
4. Update any other files that use the definitions

### Phase 4: Cleanup
1. Remove old `src/api/definitions.zig` file
2. Remove hash definitions from `src/api/resolver.zig` (move to HASHES.zig)
3. Update any remaining references
4. Final testing with `zig build test`
5. Run integration tests with `test.ps1`

## Testing & Validation

### Compilation Testing
- Run `zig build` after creating new structure to ensure no compilation errors
- Run `zig build test` to ensure all unit tests pass
- Check for any missing imports or circular dependencies

### Functional Testing
- Test core functionality: memory allocation, process listing, syscall execution
- Verify API resolution works correctly with reorganized hashes
- Test stack spoofing and other advanced features
- Run existing `test.ps1` integration tests

### Validation Checklist
- All existing functionality works identically
- No performance degradation from additional imports
- All constant values match original definitions
- All function pointer types maintain correct signatures
- Only pub items are accessible (proper encapsulation)

### Rollback Plan
- Keep git commits small and atomic for easy reversion
- Each phase creates a revertible checkpoint
- If issues arise, can rollback to previous phase
- Keep original `src/api/definitions.zig` until final validation

## Error Handling & Edge Cases

### Potential Issues
1. **Circular Dependencies:** Utility modules must stay as leaf nodes
2. **Missing Imports:** Ensure all types used by each module are properly imported
3. **Name Conflicts:** Watch for duplicate constant/structure names across modules
4. **Build Performance:** Additional imports might increase compile time
5. **API Resolution:** Verify hash values are identical when moved to HASHES.zig

### Mitigation Strategies
1. **Dependency Graph:** Map out module dependencies before implementation
2. **Incremental Testing:** Test each module immediately after creation
3. **Naming Conventions:** Namespace usage prevents most conflicts
4. **Performance Monitoring:** Measure build times before and after changes
5. **Hash Verification:** Compare hash values in original location vs. new HASHES.zig

### Handling Edge Cases
- Constants used by multiple DLLs → place in CONSTANTS.zig
- Structures that bridge concepts → create appropriate utility module
- Function pointers used across modules → decide based on primary usage pattern

## Documentation & Comments

### Module Documentation
- Each module file will have clear header comments explaining its purpose
- Constants will be grouped with section comments explaining their usage
- Structures will have inline comments for complex fields
- Function prototypes will include parameter descriptions where needed

### Example Documentation Pattern
```zig
// KERNEL32.zig - Kernel32.dll API definitions
// Contains memory management, heap operations, and process-related definitions

// Memory Protection Constants
pub const MEM_COMMIT = 0x1000; // Allocates memory charges
pub const MEM_RESERVE = 0x2000; // Reserves address space

// Function Pointer Types
pub const V_ALLOC = *const fn (?*anyopaque, usize, u32, u32) callconv(WINAPI) ?*anyopaque;
```

### README Updates
- Update project documentation to reflect new structure
- Update CLAUDE.md with new import patterns (`const defs = @import("../definitions");`)
- Update build instructions if needed

### Code Comments
- Maintain existing comment style and quality
- Add comments only where meaning isn't obvious from names
- Follow Zig documentation conventions for public APIs

## Success Criteria

1. **Compilation:** `zig build` completes without errors
2. **Testing:** `zig build test` passes all unit tests
3. **Functionality:** All existing features work identically to before
4. **Organization:** Definitions are easily found by their DLL/category
5. **Maintainability:** New definitions can be added following clear patterns
6. **Performance:** No significant build time increase
7. **Documentation:** Code remains well-commented and understandable

## Implementation Notes

- The `HASHES.zig` module will contain hash values but not the hash algorithm or resolution logic
- Hash algorithm and API resolution logic remain in `src/api/resolver.zig`
- Handle types will be distributed by usage (e.g., GDI handles in GDI32.zig)
- The `common.zig` file will continue to contain truly universal Windows types
- All public definitions will be accessible through the `defs` namespace
- Module structure supports future addition of new Windows APIs without restructuring

## Related Files

- Current monolithic definitions: `src/api/definitions.zig`
- API resolver with hash logic: `src/api/resolver.zig`
- Core utilities: `src/common.zig`
- Project root: `src/root.zig`
- Build system: `build.zig`
- Project documentation: `CLAUDE.md`, `README.md`
