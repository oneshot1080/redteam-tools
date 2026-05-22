// PROCESS.zig - Process information structures
// Contains SYSTEM_PROCESS_INFORMATION and related definitions

const common = @import("../common.zig");

// ===================================================================
// Import Dependencies
// ===================================================================
const PEB = @import("PEB.zig");

// ===================================================================
// System Information Classes
// ===================================================================
pub const SystemProcessInformation = 5;
pub const ProcessBasicInformation = 0;

// ===================================================================
// Process Information Structures
// ===================================================================
pub const PROCESS_BASIC_INFORMATION = extern struct {
    ExitStatus: i32,
    PebBaseAddress: ?*PEB.PEB,
    AffinityMask: usize,
    BasePriority: i32,
    UniqueProcessId: usize,
    InheritedFromUniqueProcessId: usize,
};

pub const STARTF_USESTDHANDLES: u32 = 0x00000100;
pub const HANDLE_FLAG_INHERIT: u32 = 0x00000001;
pub const CREATE_NO_WINDOW: u32 = 0x08000000;

pub const STARTUPINFOW = extern struct {
    cb: u32,
    lpReserved: ?[*:0]u16,
    lpDesktop: ?[*:0]u16,
    lpTitle: ?[*:0]u16,
    dwX: u32,
    dwY: u32,
    dwXSize: u32,
    dwYSize: u32,
    dwXCountChars: u32,
    dwYCountChars: u32,
    dwFillAttribute: u32,
    dwFlags: u32,
    wShowWindow: u16,
    cbReserved2: u16,
    lpReserved2: ?*u8,
    hStdInput: ?*anyopaque,
    hStdOutput: ?*anyopaque,
    hStdError: ?*anyopaque,
};

pub const PROCESS_INFORMATION = extern struct {
    hProcess: ?common.HANDLE,
    hThread: ?common.HANDLE,
    dwProcessId: u32,
    dwThreadId: u32,
};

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
    ImageName: PEB.UNICODE_STRING,
    BasePriority: i32,
    UniqueProcessId: common.HANDLE,
    InheritedFromUniqueProcessId: common.HANDLE,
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
