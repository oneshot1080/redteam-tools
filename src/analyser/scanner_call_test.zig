const std = @import("std");
const scanner = @import("scanner.zig");
const testing = std.testing;

test "scanZigCalls: basic calls" {
    const source =
        \\fn main() void {
        \\    foo();
        \\    bar(1, 2);
        \\}
        \\fn foo() void {}
        \\fn bar(a: i32, b: i32) void { _ = a; _ = b; }
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var calls = try scanner.scanZigCalls(allocator, source);
    defer {
        for (calls.items) |call| {
            allocator.free(call.caller);
            allocator.free(call.callee);
            if (call.namespace) |ns| allocator.free(ns);
        }
        calls.deinit(allocator);
    }
    
    try testing.expectEqual(@as(usize, 2), calls.items.len);
    try testing.expectEqualStrings("main", calls.items[0].caller);
    try testing.expectEqualStrings("foo", calls.items[0].callee);
    try testing.expect(calls.items[0].namespace == null);

    try testing.expectEqualStrings("main", calls.items[1].caller);
    try testing.expectEqualStrings("bar", calls.items[1].callee);
    try testing.expect(calls.items[1].namespace == null);
}

test "scanZigCalls: namespaced calls" {
    // The scanner records project-internal and WinAPI calls. Calls into the
    // Zig standard library are dropped on purpose (see the next test).
    const source =
        \\fn testFunc() void {
        \\    os.windows.kernel32.VirtualAlloc(null, 0, 0, 0);
        \\}
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var calls = try scanner.scanZigCalls(allocator, source);
    defer {
        for (calls.items) |call| {
            allocator.free(call.caller);
            allocator.free(call.callee);
            if (call.namespace) |ns| allocator.free(ns);
        }
        calls.deinit(allocator);
    }

    try testing.expectEqual(@as(usize, 1), calls.items.len);
    try testing.expectEqualStrings("testFunc", calls.items[0].caller);
    try testing.expectEqualStrings("VirtualAlloc", calls.items[0].callee);
    try testing.expectEqualStrings("os.windows.kernel32", calls.items[0].namespace.?);
}

test "scanZigCalls: std calls are skipped" {
    const source =
        \\fn testFunc() void {
        \\    std.debug.print("hello\n", .{});
        \\}
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var calls = try scanner.scanZigCalls(allocator, source);
    defer {
        for (calls.items) |call| {
            allocator.free(call.caller);
            allocator.free(call.callee);
            if (call.namespace) |ns| allocator.free(ns);
        }
        calls.deinit(allocator);
    }

    try testing.expectEqual(@as(usize, 0), calls.items.len);
}
