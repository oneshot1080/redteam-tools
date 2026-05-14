const std = @import("std");
const common = @import("../common.zig");
const windows = common.windows;
const WINAPI = common.WINAPI;

// ===================================================================
// Windows Constants
// ===================================================================
pub const MEM_COMMIT = 0x1000;
pub const MEM_RESERVE = 0x2000;
pub const PAGE_READWRITE = 0x04;
pub const PAGE_EXECUTE_READ = 0x20;
pub const HEAP_CREATE_ENABLE_EXECUTE = 0x00040000;

// ===================================================================
// Windows Structures (Precise)
// ===================================================================
pub const SYSTEM_INFO = extern struct { wProcessorArchitecture: u16, wReserved: u16, dwPageSize: u32, lpMinimumApplicationAddress: ?*anyopaque, lpMaximumApplicationAddress: ?*anyopaque, dwActiveProcessorMask: usize, dwNumberOfProcessors: u32, dwProcessorType: u32, dwAllocationGranularity: u32, wProcessorLevel: u16, wProcessorRevision: u16 };
pub const MEMORYSTATUSEX = extern struct { dwLength: u32, dwMemoryLoad: u32, ullTotalPhys: u64, ullAvailPhys: u64, ullTotalPageFile: u64, ullAvailPageFile: u64, ullTotalVirtual: u64, ullAvailVirtual: u64, ullAvailExtendedVirtual: u64 };
pub const LIST_ENTRY = extern struct { Flink: *LIST_ENTRY, Blink: *LIST_ENTRY };
pub const UNICODE_STRING = extern struct { Length: u16, MaximumLength: u16, Buffer: ?[*:0]const u16 };
pub const PEB_LDR_DATA = extern struct { Length: u32, Initialized: u32, SsHandle: ?*anyopaque, InLoadOrderModuleList: LIST_ENTRY, InMemoryOrderModuleList: LIST_ENTRY, InInitializationOrderModuleList: LIST_ENTRY };
pub const LDR_DATA_TABLE_ENTRY = extern struct { InLoadOrderLinks: LIST_ENTRY, InMemoryOrderLinks: LIST_ENTRY, InInitializationOrderLinks: LIST_ENTRY, DllBase: ?*anyopaque, EntryPoint: ?*anyopaque, SizeOfImage: u32, FullDllName: UNICODE_STRING, BaseDllName: UNICODE_STRING, Flags: u32 };
pub const PEB = extern struct { InheritedAddressSpace: u8, ReadImageFileExecOptions: u8, BeingDebugged: u8, BitField: u8, Reserved1: u32, Mutant: ?*anyopaque, ImageBaseAddress: ?*anyopaque, Ldr: *PEB_LDR_DATA, ProcessParameters: ?*anyopaque, Reserved2: [228]u8, NtGlobalFlag: u32 };
pub const WNDCLASSW = extern struct {
    style: u32,
    lpfnWndProc: *const anyopaque,
    cbClsExtra: i32,
    cbWndExtra: i32,
    hInstance: ?windows.HANDLE,
    hIcon: ?windows.HANDLE,
    hCursor: ?windows.HANDLE,
    hbrBackground: ?windows.HANDLE,
    lpszMenuName: ?[*:0]const u16,
    lpszClassName: [*:0]const u16,
};
pub const POINT = extern struct { x: i32, y: i32 };
pub const MSG = extern struct { hwnd: ?windows.HWND, message: u32, wParam: usize, lParam: isize, time: u32, pt: POINT };
pub const IMAGE_DOS_HEADER = extern struct { e_magic: u16, e_cblp: u16, e_cp: u16, e_crlc: u16, e_cparhdr: u16, e_minalloc: u16, e_maxalloc: u16, e_ss: u16, e_sp: u16, e_csum: u16, e_ip: u16, e_cs: u16, e_lfarlc: u16, e_ovno: u16, e_res: [4]u16, e_oemid: u16, e_oeminfo: u16, e_res2: [10]u16, e_lfanew: i32 };
pub const IMAGE_DATA_DIRECTORY = extern struct { VirtualAddress: u32, Size: u32 };
pub const IMAGE_FILE_HEADER = extern struct { Machine: u16, NumberOfSections: u16, TimeDateStamp: u32, PointerToSymbolTable: u32, NumberOfSymbols: u32, SizeOfOptionalHeader: u16, Characteristics: u16 };
pub const IMAGE_OPTIONAL_HEADER64 = extern struct { Magic: u16, MajorLinkerVersion: u8, MinorLinkerVersion: u8, SizeOfCode: u32, SizeOfInitializedData: u32, SizeOfUninitializedData: u32, AddressOfEntryPoint: u32, BaseOfCode: u32, ImageBase: u64, SectionAlignment: u32, FileAlignment: u32, MajorOperatingSystemVersion: u16, MinorOperatingSystemVersion: u16, MajorImageVersion: u16, MinorImageVersion: u16, MajorSubsystemVersion: u16, MinorSubsystemVersion: u16, Win32VersionValue: u32, SizeOfImage: u32, SizeOfHeaders: u32, CheckSum: u32, Subsystem: u16, DllCharacteristics: u16, SizeOfStackReserve: u64, SizeOfStackCommit: u64, SizeOfHeapReserve: u64, SizeOfHeapCommit: u64, LoaderFlags: u32, NumberOfRvaAndSizes: u32, DataDirectory: [16]IMAGE_DATA_DIRECTORY };
pub const IMAGE_NT_HEADERS64 = extern struct { Signature: u32, FileHeader: IMAGE_FILE_HEADER, OptionalHeader: IMAGE_OPTIONAL_HEADER64 };
pub const IMAGE_EXPORT_DIRECTORY = extern struct { Characteristics: u32, TimeDateStamp: u32, MajorVersion: u16, MinorVersion: u16, Name: u32, Base: u32, NumberOfFunctions: u32, NumberOfNames: u32, AddressOfFunctions: u32, AddressOfNames: u32, AddressOfNameOrdinals: u32 };

pub const IMAGE_SECTION_HEADER = extern struct {
    Name: [8]u8,
    Misc: extern union {
        PhysicalAddress: u32,
        VirtualSize: u32,
    },
    VirtualAddress: u32,
    SizeOfRawData: u32,
    PointerToRawData: u32,
    PointerToRelocations: u32,
    PointerToLinenumbers: u32,
    NumberOfRelocations: u16,
    NumberOfLinenumbers: u16,
    Characteristics: u32,
};

pub const IMAGE_SCN_MEM_EXECUTE = 0x20000000;

// ===================================================================
// Function Prototypes
// ===================================================================
pub const V_ALLOC = *const fn (?*anyopaque, usize, u32, u32) callconv(WINAPI) ?*anyopaque;
pub const V_PROT = *const fn (*anyopaque, usize, u32, *u32) callconv(WINAPI) i32;
pub const C_THREAD = *const fn (?*anyopaque, usize, *anyopaque, ?*anyopaque, u32, ?*u32) callconv(WINAPI) ?windows.HANDLE;
pub const W_OBJECT = *const fn (windows.HANDLE, u32) callconv(WINAPI) u32;
pub const C_HANDLE = *const fn (windows.HANDLE) callconv(WINAPI) i32;
pub const H_CREATE = *const fn (u32, usize, usize) callconv(WINAPI) ?windows.HANDLE;
pub const H_ALLOC = *const fn (windows.HANDLE, u32, usize) callconv(WINAPI) ?*anyopaque;
pub const H_DESTROY = *const fn (windows.HANDLE) callconv(WINAPI) i32;
pub const G_CMD = *const fn () callconv(WINAPI) [*:0]const u16;
pub const C_ARGV = *const fn ([*:0]const u16, *c_int) callconv(WINAPI) ?[*]?[*:0]const u16;
pub const L_FREE = *const fn (?*anyopaque) callconv(WINAPI) ?*anyopaque;
pub const G_S_INFO = *const fn (*SYSTEM_INFO) callconv(WINAPI) void;
pub const G_M_STAT = *const fn (*MEMORYSTATUSEX) callconv(WINAPI) i32;
pub const G_D_FREE = *const fn (?windows.LPCWSTR, ?*u64, ?*u64, ?*u64) callconv(WINAPI) i32;
pub const G_TICK = *const fn () callconv(WINAPI) u64;
pub const G_ENV = *const fn ([*:0]const u16, [*:0]u16, u32) callconv(WINAPI) u32;
pub const P_MSG = *const fn (*MSG, ?windows.HWND, u32, u32, u32) callconv(WINAPI) i32;
pub const NT_QIP = *const fn (windows.HANDLE, u32, *anyopaque, u32, ?*u32) callconv(WINAPI) i32;
pub const LOAD_LIB = *const fn ([*:0]const u16) callconv(WINAPI) ?windows.HANDLE;
pub const REG_OPEN = *const fn (windows.HANDLE, [*:0]const u16, u32, u32, *windows.HANDLE) callconv(WINAPI) i32;
pub const REG_CLOSE = *const fn (windows.HANDLE) callconv(WINAPI) i32;
pub const GET_STOCK = *const fn (i32) callconv(WINAPI) ?windows.HANDLE;
pub const CREATE_FILE = *const fn ([*:0]const u16, u32, u32, ?*anyopaque, u32, u32, ?windows.HANDLE) callconv(WINAPI) windows.HANDLE;
pub const WRITE_FILE = *const fn (windows.HANDLE, ?*const anyopaque, u32, ?*u32, ?*anyopaque) callconv(WINAPI) i32;
pub const SET_FILE_PTR = *const fn (windows.HANDLE, i32, ?*i32, u32) callconv(WINAPI) u32;

// BCrypt Constants
pub const BCRYPT_OBJECT_LENGTH = std.unicode.utf8ToUtf16LeStringLiteral("ObjectLength");
pub const BCRYPT_BLOCK_LENGTH = std.unicode.utf8ToUtf16LeStringLiteral("BlockLength");
pub const BCRYPT_CHAINING_MODE = std.unicode.utf8ToUtf16LeStringLiteral("ChainingMode");
pub const BCRYPT_CHAIN_MODE_CBC = std.unicode.utf8ToUtf16LeStringLiteral("ChainingModeCBC");
pub const BCRYPT_AES_ALGORITHM = std.unicode.utf8ToUtf16LeStringLiteral("AES");

// BCrypt Prototypes
pub const BCRYPT_OPEN_ALG = *const fn (?*?*anyopaque, [*:0]const u16, ?[*:0]const u16, u32) callconv(WINAPI) i32;
pub const BCRYPT_SET_PROP = *const fn (?*anyopaque, [*:0]const u16, [*]const u8, u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_GET_PROP = *const fn (?*anyopaque, [*:0]const u16, [*]u8, u32, *u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_GEN_KEY = *const fn (?*anyopaque, ?*?*anyopaque, ?[*]u8, u32, [*]const u8, u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_ENCRYPT = *const fn (?*anyopaque, [*]const u8, u32, ?*anyopaque, ?[*]u8, u32, ?[*]u8, u32, *u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_DECRYPT = *const fn (?*anyopaque, [*]const u8, u32, ?*anyopaque, ?[*]u8, u32, ?[*]u8, u32, *u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_CLOSE_ALG = *const fn (?*anyopaque, u32) callconv(WINAPI) i32;
pub const BCRYPT_DESTROY_KEY = *const fn (?*anyopaque) callconv(WINAPI) i32;

// Syscall Prototypes
pub const NT_CREATE_THREAD_EX = *const fn (
    ?*windows.HANDLE, // ThreadHandle
    u32, // DesiredAccess
    ?*anyopaque, // ObjectAttributes
    windows.HANDLE, // ProcessHandle
    ?*anyopaque, // lpStartAddress
    ?*anyopaque, // lpParameter
    u32, // Flags
    usize, // StackZeroBits
    usize, // SizeOfStackCommit
    usize, // SizeOfStackReserve
    ?*anyopaque // lpBytesBuffer
) callconv(WINAPI) i32;

pub const NT_ALLOCATE_VIRTUAL_MEMORY = *const fn (
    windows.HANDLE, // ProcessHandle
    ?*?*anyopaque, // BaseAddress
    usize, // ZeroBits
    ?*usize, // RegionSize
    u32, // AllocationType
    u32 // Protect
) callconv(WINAPI) i32;

// GDI & Windowing
pub const GET_DC = *const fn (?windows.HWND) callconv(WINAPI) ?common.HDC;
pub const RELEASE_DC = *const fn (?windows.HWND, common.HDC) callconv(WINAPI) i32;
pub const CREATE_COMPATIBLE_DC = *const fn (?common.HDC) callconv(WINAPI) ?common.HDC;
pub const CREATE_COMPATIBLE_BITMAP = *const fn (common.HDC, i32, i32) callconv(WINAPI) ?common.HBITMAP;
pub const SELECT_OBJECT = *const fn (common.HDC, common.HGDIOBJ) callconv(WINAPI) ?common.HGDIOBJ;
pub const BIT_BLT = *const fn (common.HDC, i32, i32, i32, i32, common.HDC, i32, i32, u32) callconv(WINAPI) i32;
pub const DELETE_DC = *const fn (common.HDC) callconv(WINAPI) i32;
pub const DELETE_OBJECT = *const fn (common.HGDIOBJ) callconv(WINAPI) i32;
pub const GET_DIBITS = *const fn (common.HDC, common.HBITMAP, u32, u32, ?*anyopaque, *BITMAPINFO, u32) callconv(WINAPI) i32;

pub const BITMAPFILEHEADER = extern struct {
    bfType: u16 align(1),
    bfSize: u32 align(1),
    bfReserved1: u16 align(1),
    bfReserved2: u16 align(1),
    bfOffBits: u32 align(1),
};

pub const BITMAPINFOHEADER = extern struct {
    biSize: u32,
    biWidth: i32,
    biHeight: i32,
    biPlanes: u16,
    biBitCount: u16,
    biCompression: u32,
    biSizeImage: u32,
    biXPelsPerMeter: i32,
    biYPelsPerMeter: i32,
    biClrUsed: u32,
    biClrImportant: u32,
};

pub const RGBQUAD = extern struct {
    rgbBlue: u8,
    rgbGreen: u8,
    rgbRed: u8,
    rgbReserved: u8,
};

pub const BITMAPINFO = extern struct {
    bmiHeader: BITMAPINFOHEADER,
    bmiColors: [1]RGBQUAD,
};

// ===================================================================
// Process Information Structures (Native)
// ===================================================================
pub const SystemProcessInformation = 5;

pub const SYSTEM_PROCESS_INFORMATION = extern struct {
    NextEntryOffset: u32,
    NumberOfThreads: u32,
    WorkingSetPrivateSize: i64,
    HardFaultCount: u32,
    NumberOfThreadsHighWatermark: u32,
    CycleTime: u64,
    CreateTime: i64,
    UserTime: i64,
    KernelTime: i64,
    ImageName: UNICODE_STRING,
    BasePriority: i32,
    UniqueProcessId: windows.HANDLE,
    InheritedFromUniqueProcessId: windows.HANDLE,
    HandleCount: u32,
    SessionId: u32,
    UniqueProcessKey: usize,
    PeakVirtualSize: usize,
    VirtualSize: usize,
    PageFaultCount: u32,
    PeakWorkingSetSize: usize,
    WorkingSetSize: usize,
    QuotaPeakPagedPoolUsage: usize,
    QuotaPagedPoolUsage: usize,
    QuotaPeakNonPagedPoolUsage: usize,
    QuotaNonPagedPoolUsage: usize,
    PagefileUsage: usize,
    PeakPagefileUsage: usize,
    PrivatePageCount: usize,
    ReadOperationCount: i64,
    WriteOperationCount: i64,
    OtherOperationCount: i64,
    ReadTransferCount: i64,
    WriteTransferCount: i64,
    OtherTransferCount: i64,
};

// ===================================================================
// Win64 Unwind Metadata
// ===================================================================
pub const RUNTIME_FUNCTION = extern struct {
    BeginAddress: u32,
    EndAddress: u32,
    UnwindData: u32,
};

pub const UNWIND_CODE = extern union {
    Code: extern struct {
        CodeOffset: u8,
        UnwindOpAndOpInfo: u8, // UnwindOp:4, OpInfo:4
    },
    FrameOffset: u16,
};

pub const UNWIND_INFO = extern struct {
    VerFlags: u8, // Version:3, Flags:5
    SizeOfProlog: u8,
    CountOfCodes: u8,
    FrameRegOffset: u8, // FrameRegister:4, FrameOffset:4
    UnwindCode: [1]UNWIND_CODE,
};

pub const UWOP_PUSH_NONVOL = 0;
pub const UWOP_ALLOC_LARGE = 1;
pub const UWOP_ALLOC_SMALL = 2;
pub const UWOP_SET_FPREG = 3;
pub const UWOP_SAVE_NONVOL = 4;
pub const UWOP_SAVE_NONVOL_FAR = 5;
pub const UWOP_EPILOG = 6;
pub const UWOP_SPARE_CODE = 7;
pub const UWOP_SAVE_XMM128 = 8;
pub const UWOP_SAVE_XMM128_FAR = 9;
pub const UWOP_PUSH_MACHFRAME = 10;
