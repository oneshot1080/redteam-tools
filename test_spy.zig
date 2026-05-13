const std = @import("std");
const root = @import("src/root.zig");

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    
    std.debug.print("Starting Keylogger (5 seconds)...\n", .{});
    try root.core.spy.startKeylogger(arena.allocator(), 5);
    std.debug.print("Keylogger stopped.\n", .{});
}
