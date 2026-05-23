// KERNEL32.zig - Kernel32.dll API definitions
// Contains memory management, heap operations, and process-related definitions

const common = @import("../common.zig");
const WINAPI = common.WINAPI;
const CONSTANTS = @import("CONSTANTS.zig");

// ===================================================================
// Memory Management Constants (Re-exported from CONSTANTS.zig)
// ===================================================================
pub const MEM_COMMIT = CONSTANTS.MEM_COMMIT;
pub const MEM_RESERVE = CONSTANTS.MEM_RESERVE;
pub const PAGE_READWRITE = CONSTANTS.PAGE_READWRITE;
pub const PAGE_EXECUTE_READ = CONSTANTS.PAGE_EXECUTE_READ;
pub const HEAP_CREATE_ENABLE_EXECUTE = CONSTANTS.HEAP_CREATE_ENABLE_EXECUTE;

// ===================================================================
// Function Pointer Types
// ===================================================================
pub const V_ALLOC = *const fn (?*anyopaque, usize, u32, u32) callconv(WINAPI) ?*anyopaque;
pub const V_PROT = *const fn (*anyopaque, usize, u32, *u32) callconv(WINAPI) i32;
pub const C_THREAD = *const fn (?*anyopaque, usize, *anyopaque, ?*anyopaque, u32, ?*u32) callconv(WINAPI) ?common.HANDLE;
pub const W_OBJECT = *const fn (common.HANDLE, u32) callconv(WINAPI) u32;
pub const C_HANDLE = *const fn (common.HANDLE) callconv(WINAPI) i32;
pub const H_CREATE = *const fn (u32, usize, usize) callconv(WINAPI) ?common.HANDLE;
pub const H_ALLOC = *const fn (common.HANDLE, u32, usize) callconv(WINAPI) ?*anyopaque;
pub const H_FREE = *const fn (common.HANDLE, u32, ?*anyopaque) callconv(WINAPI) i32;
pub const G_PROC_HEAP = *const fn () callconv(WINAPI) common.HANDLE;
pub const H_DESTROY = *const fn (common.HANDLE) callconv(WINAPI) i32;

// ===================================================================
// Additional Function Types
// ===================================================================
pub const G_CMD = *const fn () callconv(WINAPI) [*:0]const u16;
pub const C_ARGV = *const fn ([*:0]const u16, *c_int) callconv(WINAPI) ?[*]?[*:0]const u16;
pub const L_FREE = *const fn (?*anyopaque) callconv(WINAPI) ?*anyopaque;
pub const G_S_INFO = *const fn (*SYSTEM_INFO) callconv(WINAPI) void;
pub const G_M_STAT = *const fn (*MEMORYSTATUSEX) callconv(WINAPI) i32;
pub const G_D_FREE = *const fn (?common.LPCWSTR, ?*u64, ?*u64, ?*u64) callconv(WINAPI) i32;
pub const G_TICK = *const fn () callconv(WINAPI) u64;
pub const SLEEP = *const fn (u32) callconv(WINAPI) void;
pub const G_ENV = *const fn ([*:0]const u16, [*:0]u16, u32) callconv(WINAPI) u32;
pub const P_MSG = *const fn (*MSG, ?common.HWND, u32, u32, u32) callconv(WINAPI) i32;
pub const LOAD_LIB = *const fn ([*:0]const u16) callconv(WINAPI) ?common.HANDLE;
pub const REG_OPEN = *const fn (common.HANDLE, [*:0]const u16, u32, u32, *common.HANDLE) callconv(WINAPI) i32;
pub const REG_CLOSE = *const fn (common.HANDLE) callconv(WINAPI) i32;
pub const GET_STOCK = *const fn (i32) callconv(WINAPI) ?common.HANDLE;
pub const CREATE_FILE = *const fn ([*:0]const u16, u32, u32, ?*anyopaque, u32, u32, ?common.HANDLE) callconv(WINAPI) common.HANDLE;
pub const WRITE_FILE = *const fn (common.HANDLE, ?*const anyopaque, u32, ?*u32, ?*anyopaque) callconv(WINAPI) i32;
pub const SET_FILE_PTR = *const fn (common.HANDLE, i32, ?*i32, u32) callconv(WINAPI) u32;
pub const OPEN_PROCESS = *const fn (u32, i32, u32) callconv(WINAPI) ?common.HANDLE;
pub const CREATE_PROCESS = *const fn (?[*:0]const u16, ?[*:0]u16, ?*anyopaque, ?*anyopaque, bool, u32, ?*anyopaque, ?[*:0]const u16, *PROCESS.STARTUPINFOW, *PROCESS.PROCESS_INFORMATION) callconv(WINAPI) i32;
pub const CREATE_PIPE = *const fn (*common.HANDLE, *common.HANDLE, ?*anyopaque, u32) callconv(WINAPI) i32;
pub const READ_FILE = *const fn (common.HANDLE, ?*anyopaque, u32, ?*u32, ?*anyopaque) callconv(WINAPI) i32;
pub const SET_HANDLE_INFO = *const fn (common.HANDLE, u32, u32) callconv(WINAPI) i32;
pub const G_EXIT_CODE = *const fn (common.HANDLE, *u32) callconv(WINAPI) i32;
pub const GET_MODULE_HANDLE = *const fn (?[*:0]const u16) callconv(WINAPI) ?common.HANDLE;
pub const GET_VERSION = *const fn () callconv(WINAPI) u32;
pub const EXIT_PROCESS = *const fn (u32) callconv(WINAPI) noreturn;
pub const GET_CURRENT_PROCESS_ID = *const fn () callconv(WINAPI) u32;
pub const GET_COMPUTER_NAME_W = *const fn ([*:0]u16, *u32) callconv(WINAPI) i32;
pub const GET_FILE_SIZE = *const fn (common.HANDLE, ?*u32) callconv(WINAPI) u32;
pub const DELETE_FILEW = *const fn ([*:0]const u16) callconv(WINAPI) i32;

// ===================================================================
// Import Dependencies for Structures
// ===================================================================
const PEB = @import("PEB.zig");
const PROCESS = @import("PROCESS.zig");

// ===================================================================
// Windows Structures
// ===================================================================
pub const SYSTEM_INFO = extern struct {
    wProcessorArchitecture: u16,
    wReserved: u16,
    dwPageSize: u32,
    lpMinimumApplicationAddress: ?*anyopaque,
    lpMaximumApplicationAddress: ?*anyopaque,
    dwActiveProcessorMask: usize,
    dwNumberOfProcessors: u32,
    dwProcessorType: u32,
    dwAllocationGranularity: u32,
    wProcessorLevel: u16,
    wProcessorRevision: u16,
};

pub const MEMORYSTATUSEX = extern struct {
    dwLength: u32,
    dwMemoryLoad: u32,
    ullTotalPhys: u64,
    ullAvailPhys: u64,
    ullTotalPageFile: u64,
    ullAvailPageFile: u64,
    ullTotalVirtual: u64,
    ullAvailVirtual: u64,
    ullAvailExtendedVirtual: u64,
};

pub const MSG = extern struct {
    hwnd: ?common.HWND,
    message: u32,
    wParam: usize,
    lParam: isize,
    time: u32,
    pt: extern struct {
        x: i32,
        y: i32,
    },
};
