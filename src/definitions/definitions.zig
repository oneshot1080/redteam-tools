// definitions.zig - Main entry point for all Windows API definitions
// Re-exports all DLL and utility modules with clean namespace hierarchy

const std = @import("std");
const common = @import("../common.zig");

// ===================================================================
// Re-export DLL modules
// ===================================================================
pub const KERNEL32 = @import("KERNEL32.zig");
pub const NTDLL = @import("NTDLL.zig");
pub const USER32 = @import("USER32.zig");
pub const GDI32 = @import("GDI32.zig");
pub const WINHTTP = @import("WINHTTP.zig");
pub const SHELL32 = @import("SHELL32.zig");
pub const ADVAPI32 = @import("ADVAPI32.zig");
pub const BCRYPT = @import("BCRYPT.zig");

// ===================================================================
// Re-export utility modules
// ===================================================================
pub const HASHES = @import("HASHES.zig");
pub const CONSTANTS = @import("CONSTANTS.zig");
pub const PROCESS = @import("PROCESS.zig");
pub const PEB_MOD = @import("PEB.zig"); // Keep PEB_MOD because PEB is exported later
pub const PE = @import("PE.zig");
pub const UNWIND = @import("UNWIND.zig");
pub const THREAD = @import("THREAD.zig");

// ===================================================================
// Re-export commonly used structures and constants for convenience
// ===================================================================
// This allows usage like defs.PEB instead of defs.PEB.PEB for common items
pub const PEB = @import("PEB.zig").PEB;
pub const UNICODE_STRING = @import("PEB.zig").UNICODE_STRING;
pub const LIST_ENTRY = @import("PEB.zig").LIST_ENTRY;
pub const LDR_DATA_TABLE_ENTRY = @import("PEB.zig").LDR_DATA_TABLE_ENTRY;
pub const SYSTEM_PROCESS_INFORMATION = @import("PROCESS.zig").SYSTEM_PROCESS_INFORMATION;
pub const STARTUPINFOW = @import("PROCESS.zig").STARTUPINFOW;
pub const PROCESS_INFORMATION = @import("PROCESS.zig").PROCESS_INFORMATION;
pub const RUNTIME_FUNCTION = @import("UNWIND.zig").RUNTIME_FUNCTION;
pub const UNWIND_INFO = @import("UNWIND.zig").UNWIND_INFO;
pub const CONTEXT = @import("THREAD.zig").CONTEXT;

// Re-export commonly used constants
pub const MEM_COMMIT = @import("KERNEL32.zig").MEM_COMMIT;
pub const MEM_RESERVE = @import("KERNEL32.zig").MEM_RESERVE;
pub const PAGE_READWRITE = @import("KERNEL32.zig").PAGE_READWRITE;
pub const PAGE_EXECUTE_READ = @import("KERNEL32.zig").PAGE_EXECUTE_READ;
pub const HEAP_CREATE_ENABLE_EXECUTE = @import("KERNEL32.zig").HEAP_CREATE_ENABLE_EXECUTE;
pub const IMAGE_SCN_MEM_EXECUTE = @import("CONSTANTS.zig").IMAGE_SCN_MEM_EXECUTE;
pub const SystemProcessInformation = @import("PROCESS.zig").SystemProcessInformation;

// Constants
pub const SRCCOPY = @import("CONSTANTS.zig").SRCCOPY;
pub const BI_RGB = @import("CONSTANTS.zig").BI_RGB;
pub const DIB_RGB_COLORS = @import("CONSTANTS.zig").DIB_RGB_COLORS;
