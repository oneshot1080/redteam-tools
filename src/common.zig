const std = @import("std");
const builtin = @import("builtin");
pub const windows = std.os.windows;
pub const WINAPI = std.builtin.CallingConvention.winapi;

// Type Definitions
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
        std.debug.print("[*] Debug: " ++ fmt ++ "\n", args);
    }
}

/// Runtime string obfuscation using a simple rolling XOR (LCG-based)
/// This helps avoid static string detection.
pub fn obfuscateString(str: []u8, key: u8) void {
    var k = key;
    for (str) |*b| {
        b.* ^= k;
        k = k +% 0x13; // Simple LCG
    }
}

/// Helper to decrypt a string at runtime, use it, then stomp it
pub fn withDecryptedString(comptime encrypted: []const u8, key: u8, callback: anytype) !void {
    var buffer: [encrypted.len]u8 = undefined;
    @memcpy(&buffer, encrypted);

    // Decrypt
    var k = key;
    for (&buffer) |*b| {
        b.* ^= k;
        k = k +% 0x13;
    }

    // Use it
    _ = callback(&buffer);

    // Stomp (Zero out)
    @memset(&buffer, 0);
}
