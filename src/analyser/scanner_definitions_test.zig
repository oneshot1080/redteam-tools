const std = @import("std");
const scanner = @import("scanner.zig");

test "scanZigDefinitions - detect const function" {
    const allocator = std.testing.allocator;
    const source =
        \\pub fn normalFn() void {}
        \\const constFn = fn() void {};
        \\pub const pubConstFn = fn(a: i32) bool { return a > 0; };
        \\const notAFn = 42;
    ;
    const source_z = try allocator.dupeZ(u8, source);
    defer allocator.free(source_z);

    var defs = try scanner.scanZigDefinitions(allocator, source_z);
    defer {
        for (defs.items) |item| allocator.free(item);
        defs.deinit(allocator);
    }

    try std.testing.expectEqual(@as(usize, 3), defs.items.len);
    
    var foundNormal = false;
    var foundConst = false;
    var foundPubConst = false;

    for (defs.items) |def| {
        if (std.mem.eql(u8, def, "normalFn")) foundNormal = true;
        if (std.mem.eql(u8, def, "constFn")) foundConst = true;
        if (std.mem.eql(u8, def, "pubConstFn")) foundPubConst = true;
    }

    try std.testing.expect(foundNormal);
    try std.testing.expect(foundConst);
    try std.testing.expect(foundPubConst);
}
