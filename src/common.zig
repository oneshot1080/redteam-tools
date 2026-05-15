const std = @import("std");
const builtin = @import("builtin");
pub const windows = std.os.windows;
pub const WINAPI = std.builtin.CallingConvention.winapi;

// Stealthy Type Definitions
pub const HANDLE = *anyopaque;
pub const HWND = *anyopaque;
pub const HINSTANCE = *anyopaque;
pub const LPCWSTR = [*:0]const u16;
pub const LPWSTR = [*:0]u16;
pub const PVOID = ?*anyopaque;
pub const DWORD = u32;
pub const WORD = u16;
pub const BYTE = u8;
pub const ULONG = u32;
pub const LONG = i32;

// Missing GDI Handles in some Zig versions
pub const HDC = *anyopaque;
pub const HBITMAP = *anyopaque;
pub const HGDIOBJ = *anyopaque;
pub const HMENU = *anyopaque;

pub const is_debug = builtin.mode == .Debug;

pub fn dbg(comptime fmt: []const u8, args: anytype) void {
    if (comptime is_debug) {
        // Use a simple printer to avoid large std.debug.print overhead if possible,
        // but for now, we'll keep it as the user requested "dbg" replacement.
        std.debug.print("[*] Debug: " ++ fmt ++ "\n", args);
    }
}
