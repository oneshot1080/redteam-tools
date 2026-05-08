const std = @import("std");
const math = std.math;
const windows = std.os.windows;
const WINAPI = std.builtin.CallingConvention.winapi;

extern "kernel32" fn CreateFileW(
    lpFileName: [*:0]const u16,
    dwDesiredAccess: u32,
    dwShareMode: u32,
    lpSecurityAttributes: ?*anyopaque,
    dwCreationDisposition: u32,
    dwFlagsAndAttributes: u32,
    hTemplateFile: ?*anyopaque,
) callconv(WINAPI) windows.HANDLE;

extern "kernel32" fn GetFileSize(hfile: windows.HANDLE, lpFileSizeHigh: ?*u32) callconv(WINAPI) u32;
extern "kernel32" fn ReadFile(
    hFile: windows.HANDLE,
    lpBuffer: [*]u8,
    nNumberOfBytesToRead: u32,
    lpNumberOfBytesRead: *u32,
    lpOverlapped: ?*anyopaque,
) callconv(WINAPI) windows.BOOL;
extern "kernel32" fn CloseHandle(hObject: windows.HANDLE) callconv(WINAPI) windows.BOOL;
extern "kernel32" fn GetLastError() callconv(WINAPI) u32;

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();

    // 1. Get args via arena allocator (Juicy Main pattern)
    const args = init.minimal.args.toSlice(arena) catch {
        std.debug.print("Error: Could not get args\n", .{});
        return;
    };

    if (args.len < 2) {
        std.debug.print("Usage: entropy <file_path>\n", .{});
        return;
    }
    const file_path = args[1];

    // 2. Open file
    var file_path_w = arena.alloc(u16, file_path.len + 1) catch return;
    for (file_path, 0..) |c, i| {
        file_path_w[i] = @as(u16, c);
    }
    file_path_w[file_path.len] = 0;

    const handle = CreateFileW(
        @ptrCast(file_path_w.ptr),
        0x80000000, // GENERIC_READ
        1,          // FILE_SHARE_READ
        null,
        3,          // OPEN_EXISTING
        128,        // FILE_ATTRIBUTE_NORMAL
        null,
    );

    if (handle == windows.INVALID_HANDLE_VALUE) {
        std.debug.print("Error: Could not open file '{s}' (Error: {d})\n", .{ file_path, GetLastError() });
        return;
    }
    defer _ = CloseHandle(handle);

    // 3. Get file size
    var size_high: u32 = 0;
    const size_low = GetFileSize(handle, &size_high);
    const size = (@as(u64, size_high) << 32) | size_low;

    if (size == 0) {
        std.debug.print("File is empty (Entropy: 0.0)\n", .{});
        return;
    }

    // 4. Read file
    const buffer = gpa.alloc(u8, @as(usize, size)) catch {
        std.debug.print("Error: Out of memory\n", .{});
        return;
    };
    defer gpa.free(buffer);

    var bytes_read: u32 = 0;
    if (ReadFile(handle, buffer.ptr, @as(u32, @truncate(size)), &bytes_read, null) == .FALSE) {
        std.debug.print("Error: Could not read file (Error: {d})\n", .{ GetLastError() });
        return;
    }

    // 5. Calculate frequencies
    var counts = [_]usize{0} ** 256;
    for (buffer[0..bytes_read]) |byte| {
        counts[byte] += 1;
    }

    // 6. Calculate Shannon Entropy
    var entropy: f64 = 0;
    const total_len_f = @as(f64, @floatFromInt(bytes_read));

    for (counts) |count| {
        if (count > 0) {
            const p = @as(f64, @floatFromInt(count)) / total_len_f;
            entropy -= p * (math.log2(p));
        }
    }

    // 7. Output results
    std.debug.print("File: {s}\n", .{file_path});
    std.debug.print("Size: {d} bytes\n", .{bytes_read});
    std.debug.print("Shannon Entropy: {d:.4} bits/byte\n", .{entropy});

    if (entropy > 7.0) {
        std.debug.print("Warning: High entropy detected (> 7.0). This file likely contains encrypted or compressed data.\n", .{});
    } else {
        std.debug.print("Info: Normal entropy detected.\n", .{});
    }
}
