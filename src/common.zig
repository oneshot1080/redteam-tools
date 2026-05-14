const std = @import("std");
const builtin = @import("builtin");
pub const windows = std.os.windows;
pub const WINAPI = std.builtin.CallingConvention.winapi;

// Missing GDI Handles in some Zig versions
pub const HDC = *anyopaque;
pub const HBITMAP = *anyopaque;
pub const HGDIOBJ = *anyopaque;

pub const is_debug = builtin.mode == .Debug;

pub fn dbg(comptime fmt: []const u8, args: anytype) void {
    if (comptime is_debug) {
        std.debug.print("[*] Debug: " ++ fmt ++ "\n", args);
    }
}
