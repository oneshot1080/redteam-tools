const std = @import("std");
const root = @import("../root.zig");
const api = root.api;
const syscalls = root.core.syscalls;
const dbg = root.common.dbg;

pub fn listProcesses(allocator: std.mem.Allocator) !void {
    dbg("Gathering Process List via Indirect Syscall (NtQuerySystemInformation)...", .{});

    var buffer_size: u32 = 0x10000; // 64KB initial buffer
    var buffer = try allocator.alloc(u8, buffer_size);
    defer allocator.free(buffer);

    var return_length: u32 = 0;

    // 1. Query System Info (Loop until buffer is big enough)
    while (true) {
        const status = syscalls.NtQuerySystemInformation(
            api.defs.SystemProcessInformation,
            buffer.ptr,
            buffer_size,
            &return_length,
        );

        if (status == 0) break; // STATUS_SUCCESS

        if (status == 0xC0000004) { // STATUS_INFO_LENGTH_MISMATCH
            allocator.free(buffer);
            buffer_size = return_length + 0x2000; // Add some padding
            buffer = try allocator.alloc(u8, buffer_size);
            continue;
        }

        dbg("NtQuerySystemInformation failed with status: 0x{X}", .{status});
        return error.SyscallFailed;
    }

    // 2. Parse the buffer
    var offset: usize = 0;
    while (true) {
        const p_info: *api.defs.SYSTEM_PROCESS_INFORMATION = @ptrCast(@alignCast(buffer[offset..].ptr));
        
        const pid = @intFromPtr(p_info.UniqueProcessId);
        
        // Trích xuất tên tiến trình (Unicode String)
        if (p_info.ImageName.Buffer) |name_ptr| {
            // Trong thực tế, ta sẽ gửi data này về C2. 
            // Ở bản PoC này, ta log ra debug console.
            const name_len = p_info.ImageName.Length / 2;
            _ = name_ptr;
            _ = name_len;
            dbg("[PID: {d: >5}] Name: (Unicode Name)", .{ pid });
        } else {
            dbg("[PID: {d: >5}] Name: [System Idle Process]", .{pid});
        }

        if (p_info.NextEntryOffset == 0) break;
        offset += p_info.NextEntryOffset;
    }
    
    dbg("Process listing complete.", .{});
}
