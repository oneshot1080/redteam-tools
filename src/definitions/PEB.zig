// PEB.zig - PEB and loader structures
// Contains PEB, LDR, and related structures for API resolution

const common = @import("../common.zig");

// ===================================================================
// PEB and Loader Structures
// ===================================================================
pub const LIST_ENTRY = extern struct { Flink: *LIST_ENTRY, Blink: *LIST_ENTRY };

pub const UNICODE_STRING = extern struct { Length: u16, MaximumLength: u16, Buffer: ?[*:0]const u16 };

pub const PEB_LDR_DATA = extern struct { Length: u32, Initialized: u32, SsHandle: ?*anyopaque, InLoadOrderModuleList: LIST_ENTRY, InMemoryOrderModuleList: LIST_ENTRY, InInitializationOrderModuleList: LIST_ENTRY };

pub const LDR_DATA_TABLE_ENTRY = extern struct { InLoadOrderLinks: LIST_ENTRY, InMemoryOrderLinks: LIST_ENTRY, InInitializationOrderLinks: LIST_ENTRY, DllBase: ?*anyopaque, EntryPoint: ?*anyopaque, SizeOfImage: u32, FullDllName: UNICODE_STRING, BaseDllName: UNICODE_STRING, Flags: u32 };

pub const PEB = extern struct { InheritedAddressSpace: u8, ReadImageFileExecOptions: u8, BeingDebugged: u8, BitField: u8, Reserved1: u32, Mutant: ?*anyopaque, ImageBaseAddress: ?*anyopaque, Ldr: *PEB_LDR_DATA, ProcessParameters: ?*anyopaque, Reserved2: [228]u8, NtGlobalFlag: u32 };

// ===================================================================
// Import Dependencies
// ===================================================================
const PE = @import("PE.zig");

// ===================================================================
// Re-export PE structures (needed for API resolution)
// ===================================================================
pub const IMAGE_DOS_HEADER = PE.IMAGE_DOS_HEADER;
pub const IMAGE_DATA_DIRECTORY = PE.IMAGE_DATA_DIRECTORY;
pub const IMAGE_FILE_HEADER = PE.IMAGE_FILE_HEADER;
pub const IMAGE_OPTIONAL_HEADER64 = PE.IMAGE_OPTIONAL_HEADER64;
pub const IMAGE_NT_HEADERS64 = PE.IMAGE_NT_HEADERS64;
pub const IMAGE_EXPORT_DIRECTORY = PE.IMAGE_EXPORT_DIRECTORY;
pub const IMAGE_SECTION_HEADER = PE.IMAGE_SECTION_HEADER;