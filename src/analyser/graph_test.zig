const std = @import("std");
const graph = @import("graph.zig");
const testing = std.testing;

test "addNode stores one node per file" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var g = graph.GRAPH.init(allocator);
    defer g.deinit();

    try g.addNode("agent.zig", .zig);
    try g.addNode("stub.S", .@"asm");
    // Adding the same file twice must not create a second node.
    try g.addNode("agent.zig", .zig);

    try testing.expectEqual(@as(usize, 2), g.nodes.count());
}

test "addNode keeps the identifier it was given" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var g = graph.GRAPH.init(allocator);
    defer g.deinit();

    try g.addNode("agent.zig", .zig);

    const node = g.nodes.getPtr("agent.zig") orelse return error.NodeMissing;
    try testing.expectEqual(graph.NODE_TYPE.zig, node.type);
    try testing.expectEqual(@as(usize, 0), node.symbols.items.len);
}

test "append a symbol to a node" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var g = graph.GRAPH.init(allocator);

    try g.addNode("agent.zig", .zig);

    const node = g.nodes.getPtr("agent.zig") orelse return error.NodeMissing;
    try node.symbols.append(allocator, .{ .name = "main", .metadata = .{} });

    try testing.expectEqual(@as(usize, 1), node.symbols.items.len);
    try testing.expectEqualStrings("main", node.symbols.items[0].name);
    // No g.deinit() on purpose: this test is about append alone.
}

test "graph deinit frees a graph that has symbols and links" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var g = graph.GRAPH.init(allocator);

    try g.addNode("agent.zig", .zig);
    try g.addNode("stub.S", .@"asm");
    try g.addSymbol("agent.zig", "main", .{});
    try g.addLink("agent.zig", "main", "stub.S", "syscall_stub", .call);

    g.deinit();
}

test "addSymbol and addLink keep the graph consistent" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var g = graph.GRAPH.init(allocator);
    defer g.deinit();

    try g.addNode("agent.zig", .zig);
    try g.addNode("stub.S", .@"asm");
    try g.addSymbol("agent.zig", "main", .{});
    try g.addLink("agent.zig", "main", "stub.S", "syscall_stub", .call);
    // The same link twice must be stored once.
    try g.addLink("agent.zig", "main", "stub.S", "syscall_stub", .call);

    const node = g.nodes.getPtr("agent.zig") orelse return error.NodeMissing;
    try testing.expectEqual(@as(usize, 1), node.symbols.items.len);
    try testing.expectEqual(@as(usize, 1), g.links.items.len);
}
