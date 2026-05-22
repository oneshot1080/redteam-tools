// NTDLL.zig - Ntdll.dll API definitions
// Contains syscall wrappers and process information APIs

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// ===================================================================
// Import Dependencies
// ===================================================================
const PEB = @import("PEB.zig");
const PROCESS = @import("PROCESS.zig");

// ===================================================================
// System Structures
// ===================================================================
pub const OBJECT_ATTRIBUTES = extern struct {
    Length: u32,
    RootDirectory: ?*anyopaque,
    ObjectName: ?*anyopaque,
    Attributes: u32,
    SecurityDescriptor: ?*anyopaque,
    SecurityQualityOfService: ?*anyopaque,
};

pub const MEMORY_BASIC_INFORMATION = extern struct {
    BaseAddress: ?*anyopaque,
    AllocationBase: ?*anyopaque,
    AllocationProtect: u32,
    PartitionId: u16,
    RegionSize: usize,
    State: u32,
    Protect: u32,
    Type: u32,
};

// ===================================================================
// Syscall Function Prototypes
// ===================================================================
pub const NT_QIP = *const fn (common.HANDLE, u32, *anyopaque, u32, ?*u32) callconv(WINAPI) i32;

pub const NT_CREATE_THREAD_EX = *const fn (
    ?*common.HANDLE, // ThreadHandle
    u32, // DesiredAccess
    ?*anyopaque, // ObjectAttributes
    common.HANDLE, // ProcessHandle
    ?*anyopaque, // lpStartAddress
    ?*anyopaque, // lpParameter
    u32, // Flags
    usize, // StackZeroBits
    usize, // SizeOfStackCommit
    usize, // SizeOfStackReserve
    ?*anyopaque, // lpBytesBuffer
) callconv(WINAPI) i32;

pub const NT_ALLOCATE_VIRTUAL_MEMORY = *const fn (
    common.HANDLE, // ProcessHandle
    ?*?*anyopaque, // BaseAddress
    usize, // ZeroBits
    ?*usize, // RegionSize
    u32, // AllocationType
    u32, // Protect
) callconv(WINAPI) i32;

pub const NT_PROTECT_VIRTUAL_MEMORY = *const fn (
    common.HANDLE, // ProcessHandle
    ?*?*anyopaque, // BaseAddress
    ?*usize, // RegionSize
    u32, // NewProtect
    *u32, // OldProtect
) callconv(WINAPI) i32;

pub const NT_WRITE_VIRTUAL_MEMORY = *const fn (
    common.HANDLE, // ProcessHandle
    ?*anyopaque, // BaseAddress
    ?*const anyopaque, // Buffer
    usize, // NumberOfBytesToWrite
    ?*usize, // NumberOfBytesWritten
) callconv(WINAPI) i32;

// ===================================================================
// Re-export Process Information (from PROCESS.zig)
// ===================================================================
pub const SystemProcessInformation = PROCESS.SystemProcessInformation;
pub const SYSTEM_PROCESS_INFORMATION = PROCESS.SYSTEM_PROCESS_INFORMATION;
