const std = @import("std");
const testing = std.testing;
const graph = @import("graph.zig");
const crawler = @import("crawler.zig");

test "basic crawler logic" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var g = graph.GRAPH.init(allocator);
    defer g.deinit();

    const io = std.Options.debug_io;
    var c = crawler.CRAWLER.init(allocator, io, &g);
    defer c.deinit();

    const cwd = std.Io.Dir.cwd();
    
    // Create test directory using system command or 0.16.0 way
    // For now, let's assume zig-cache/test_crawler exists or we can create it
    // I'll use a simpler approach: just test on a known file if possible, or mock
    
    // Try to create dir via Io
    _ = cwd.createDirPath(io, "zig-cache/test_crawler") catch {};

    const file1_path = "zig-cache/test_crawler/file1.zig";
    try cwd.writeFile(io, .{ .sub_path = file1_path, .data = "const f2 = @import(\"file2.zig\");" });
    
    const file2_path = "zig-cache/test_crawler/file2.zig";
    try cwd.writeFile(io, .{ .sub_path = file2_path, .data = "const f3 = @import(\"file3.S\");" });

    const file3_path = "zig-cache/test_crawler/file3.S";
    try cwd.writeFile(io, .{ .sub_path = file3_path, .data = ".global my_test_symbol\nmy_test_symbol:\n  ret\n" });

    const abs_path = try std.fs.path.resolve(allocator, &.{file1_path});
    defer allocator.free(abs_path);

    try c.crawl(abs_path);

    const f1_res = try std.fs.path.resolve(allocator, &.{file1_path});
    const f2_res = try std.fs.path.resolve(allocator, &.{file2_path});
    const f3_res = try std.fs.path.resolve(allocator, &.{file3_path});
    defer allocator.free(f1_res);
    defer allocator.free(f2_res);
    defer allocator.free(f3_res);

    try testing.expect(g.nodes.contains(f1_res));
    try testing.expect(g.nodes.contains(f2_res));
    try testing.expect(g.nodes.contains(f3_res));

    if (g.nodes.get(f3_res)) |node| {
        try testing.expectEqual(graph.NODE_TYPE.@"asm", node.type);
        try testing.expectEqual(@as(usize, 1), node.symbols.items.len);
        try testing.expectEqualStrings("my_test_symbol", node.symbols.items[0].name);
    } else {
        return error.NodeNotFound;
    }
}
