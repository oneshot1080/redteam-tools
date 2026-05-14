// KERNEL32.zig - Kernel32.dll API definitions
// Contains memory management, heap operations, and process-related definitions

const std = @import("std");
const WINAPI = std.builtin.CallingConvention.winapi;

// Import windows types from standard library
pub const windows = std.os.windows;

// ===================================================================
// Memory Management Constants
// ===================================================================
pub const MEM_COMMIT = 0x1000;
pub const MEM_RESERVE = 0x2000;
pub const PAGE_READWRITE = 0x04;
pub const PAGE_EXECUTE_READ = 0x20;
pub const HEAP_CREATE_ENABLE_EXECUTE = 0x00040000;

// ===================================================================
// System and Memory Structures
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

pub const POINT = extern struct {
    x: i32,
    y: i32,
};

pub const MSG = extern struct {
    hwnd: ?windows.HWND,
    message: u32,
    wParam: usize,
    lParam: isize,
    time: u32,
    pt: POINT,
};

// ===================================================================
// Function Pointer Types
// ===================================================================
pub const V_ALLOC = *const fn (?*anyopaque, usize, u32, u32) callconv(WINAPI) ?*anyopaque;
pub const V_PROT = *const fn (*anyopaque, usize, u32, *u32) callconv(WINAPI) i32;
pub const C_THREAD = *const fn (?*anyopaque, usize, *anyopaque, ?*anyopaque, u32, ?*u32) callconv(WINAPI) ?windows.HANDLE;
pub const W_OBJECT = *const fn (windows.HANDLE, u32) callconv(WINAPI) u32;
pub const C_HANDLE = *const fn (windows.HANDLE) callconv(WINAPI) i32;
pub const H_CREATE = *const fn (u32, usize, usize) callconv(WINAPI) ?windows.HANDLE;
pub const H_ALLOC = *const fn (windows.HANDLE, u32, usize) callconv(WINAPI) ?*anyopaque;
pub const H_DESTROY = *const fn (windows.HANDLE) callconv(WINAPI) i32;

// ===================================================================
// Additional Function Types
// ===================================================================
pub const G_CMD = *const fn () callconv(WINAPI) [*:0]const u16;
pub const C_ARGV = *const fn ([*:0]const u16, *c_int) callconv(WINAPI) ?[*]?[*:0]const u16;
pub const L_FREE = *const fn (?*anyopaque) callconv(WINAPI) ?*anyopaque;
pub const G_S_INFO = *const fn (*SYSTEM_INFO) callconv(WINAPI) void;
pub const G_M_STAT = *const fn (*MEMORYSTATUSEX) callconv(WINAPI) i32;
pub const G_D_FREE = *const fn (?windows.LPCWSTR, ?*u64, ?*u64, ?*u64) callconv(WINAPI) i32;
pub const G_TICK = *const fn () callconv(WINAPI) u64;
pub const G_ENV = *const fn ([*:0]const u16, [*:0]u16, u32) callconv(WINAPI) u32;
pub const P_MSG = *const fn (*MSG, ?windows.HWND, u32, u32, u32) callconv(WINAPI) i32;
pub const LOAD_LIB = *const fn ([*:0]const u16) callconv(WINAPI) ?windows.HANDLE;
pub const REG_OPEN = *const fn (windows.HANDLE, [*:0]const u16, u32, u32, *windows.HANDLE) callconv(WINAPI) i32;
pub const REG_CLOSE = *const fn (windows.HANDLE) callconv(WINAPI) i32;
pub const GET_STOCK = *const fn (i32) callconv(WINAPI) ?windows.HANDLE;
pub const CREATE_FILE = *const fn ([*:0]const u16, u32, u32, ?*anyopaque, u32, u32, ?windows.HANDLE) callconv(WINAPI) windows.HANDLE;
pub const WRITE_FILE = *const fn (windows.HANDLE, ?*const anyopaque, u32, ?*u32, ?*anyopaque) callconv(WINAPI) i32;
pub const SET_FILE_PTR = *const fn (windows.HANDLE, i32, ?*i32, u32) callconv(WINAPI) u32;

// ===================================================================
// Import Dependencies for Structures
// ===================================================================
// Note: These will be created in subsequent tasks
// const CONSTANTS = @import("CONSTANTS.zig");
// const PEB = @import("PEB.zig");
// const PROCESS = @import("PROCESS.zig");
