const std = @import("std");
const root = @import("src/root.zig");

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    
    std.debug.print("Dispatching Spy Task...\n", .{});
    // PEX_KEYLOG might not exist in TaskType yet, I need to check tasking.zig
    const packet = root.core.tasking.TaskPacket{
        .task_id = .PEX_KEYLOG,
        .args = "5", // 5 seconds duration for test
    };
    root.core.tasking.DispatchTask(arena.allocator(), packet);
}
