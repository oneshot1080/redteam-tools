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

// ===================================================================
// Process Information Structures
// ===================================================================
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
    UniqueProcessId: common.windows.HANDLE,
    InheritedFromUniqueProcessId: common.windows.HANDLE,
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