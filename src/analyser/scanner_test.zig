const std = @import("std");
const scanner = @import("scanner.zig");
const testing = std.testing;

test "scanZigImports: basic internal imports" {
    const source =
        \\const std = @import("std");
        \\const common = @import("common.zig");
        \\const core = @import("./core/injector.zig");
        \\const parent = @import("../resolver.zig");
        \\const builtin = @import("builtin");
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var imports = try scanner.scanZigImports(allocator, source);
    defer {
        for (imports.items) |item| {
            allocator.free(item.path);
            if (item.alias) |alias| allocator.free(alias);
        }
        imports.deinit(allocator);
    }
    
    // Should only contain internal imports
    try testing.expectEqual(@as(usize, 3), imports.items.len);
    try testing.expectEqualStrings("common.zig", imports.items[0].path);
    try testing.expectEqualStrings("./core/injector.zig", imports.items[1].path);
    try testing.expectEqualStrings("../resolver.zig", imports.items[2].path);
}

test "scanZigImports: handle .S files" {
    const source =
        \\const syscalls = @import("core/syscall_stub.S");
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var imports = try scanner.scanZigImports(allocator, source);
    defer {
        for (imports.items) |item| {
            allocator.free(item.path);
            if (item.alias) |alias| allocator.free(alias);
        }
        imports.deinit(allocator);
    }
    
    try testing.expectEqual(@as(usize, 1), imports.items.len);
    try testing.expectEqualStrings("core/syscall_stub.S", imports.items[0].path);
}

test "scanZigImports: ignore @import in comments or strings" {
    const source =
        \\// const ignored = @import("ignored.zig");
        \\const valid = @import("valid.zig");
        \\const str = "This is not an @import(\"also_ignored.zig\")";
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var imports = try scanner.scanZigImports(allocator, source);
    defer {
        for (imports.items) |item| {
            allocator.free(item.path);
            if (item.alias) |alias| allocator.free(alias);
        }
        imports.deinit(allocator);
    }
    
    try testing.expectEqual(@as(usize, 1), imports.items.len);
    try testing.expectEqualStrings("valid.zig", imports.items[0].path);
}

test "scanZigImports: handle escaped characters" {
    const source =
        \\const escaped = @import("./folder\x20with\x20space/file.zig");
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var imports = try scanner.scanZigImports(allocator, source);
    defer {
        for (imports.items) |item| {
            allocator.free(item.path);
            if (item.alias) |alias| allocator.free(alias);
        }
        imports.deinit(allocator);
    }
    
    try testing.expectEqual(@as(usize, 1), imports.items.len);
    try testing.expectEqualStrings("./folder with space/file.zig", imports.items[0].path);
}

test "scanAsmSymbols: basic global symbols" {
    const source =
        \\.global my_symbol
        \\.globl another_symbol
        \\my_symbol:
        \\  mov rax, 1
        \\another_symbol:
        \\  ret
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var symbols = try scanner.scanAsmSymbols(allocator, source);
    defer {
        for (symbols.items) |item| allocator.free(item);
        symbols.deinit(allocator);
    }
    
    try testing.expectEqual(@as(usize, 2), symbols.items.len);
    try testing.expectEqualStrings("my_symbol", symbols.items[0]);
    try testing.expectEqualStrings("another_symbol", symbols.items[1]);
}

test "scanAsmSymbols: multiple symbols on one line" {
    const source =
        \\.global sym1, sym2, sym3
        \\.globl sym4 sym5
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var symbols = try scanner.scanAsmSymbols(allocator, source);
    defer {
        for (symbols.items) |item| allocator.free(item);
        symbols.deinit(allocator);
    }
    
    try testing.expectEqual(@as(usize, 5), symbols.items.len);
    try testing.expectEqualStrings("sym1", symbols.items[0]);
    try testing.expectEqualStrings("sym2", symbols.items[1]);
    try testing.expectEqualStrings("sym3", symbols.items[2]);
    try testing.expectEqualStrings("sym4", symbols.items[3]);
    try testing.expectEqualStrings("sym5", symbols.items[4]);
}

test "scanAsmSymbols: handle whitespace and comments" {
    const source =
        \\    .global    indented_sym
        \\// .global commented_out
        \\  .globl tabbed_sym   
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var symbols = try scanner.scanAsmSymbols(allocator, source);
    defer {
        for (symbols.items) |item| allocator.free(item);
        symbols.deinit(allocator);
    }
    
    try testing.expectEqual(@as(usize, 2), symbols.items.len);
    try testing.expectEqualStrings("indented_sym", symbols.items[0]);
    try testing.expectEqualStrings("tabbed_sym", symbols.items[1]);
}

test "scanZigDefinitions: basic function definitions" {
    const source =
        \\pub fn firstFunction() void {}
        \\fn secondFunction(a: i32) i32 { return a; }
        \\export fn thirdFunction() callconv(.C) void {}
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var definitions = try scanner.scanZigDefinitions(allocator, source);
    defer {
        for (definitions.items) |item| allocator.free(item);
        definitions.deinit(allocator);
    }
    
    try testing.expectEqual(@as(usize, 3), definitions.items.len);
    try testing.expectEqualStrings("firstFunction", definitions.items[0]);
    try testing.expectEqualStrings("secondFunction", definitions.items[1]);
    try testing.expectEqualStrings("thirdFunction", definitions.items[2]);
}

