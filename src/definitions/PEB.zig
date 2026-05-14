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

pub const PEB = extern struct {
    InheritedAddressSpace: u8,       // 0x00
    ReadImageFileExecOptions: u8,    // 0x01
    BeingDebugged: u8,               // 0x02
    BitField: u8,                    // 0x03
    Padding0: u32,                   // 0x04
    Mutant: ?*anyopaque,             // 0x08
    ImageBaseAddress: ?*anyopaque,    // 0x10
    Ldr: *PEB_LDR_DATA,              // 0x18
    ProcessParameters: ?*anyopaque,  // 0x20
    SubSystemData: ?*anyopaque,      // 0x28
    ProcessHeap: ?*anyopaque,        // 0x30
    FastPebLock: ?*anyopaque,        // 0x38
    AtlThunkSListPtr: ?*anyopaque,   // 0x40
    IFEOKey: ?*anyopaque,            // 0x48
    CrossProcessFlags: u32,          // 0x50
    Padding1: u32,                   // 0x54
    KernelCallbackTable: ?*anyopaque, // 0x58
    SystemReserved: u32,             // 0x60
    AtlThunkSListPtr32: u32,         // 0x64
    ApiSetMap: ?*anyopaque,          // 0x68
    TlsExpansionCounter: u32,        // 0x70
    Padding2: u32,                   // 0x74
    TlsBitmap: ?*anyopaque,          // 0x78
    TlsBitmapBits: [2]u32,           // 0x80
    ReadOnlySharedMemoryBase: ?*anyopaque, // 0x88
    SharedData: ?*anyopaque,         // 0x90
    ReadOnlyStaticServerData: ?*anyopaque, // 0x98
    AnsiCodePageData: ?*anyopaque,   // 0xA0
    OemCodePageData: ?*anyopaque,    // 0xA8
    UnicodeCaseTableData: ?*anyopaque, // 0xB0
    NumberOfProcessors: u32,         // 0xB8
    NtGlobalFlag: u32,               // 0xBC
};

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