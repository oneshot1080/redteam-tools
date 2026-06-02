# Zig AST Scanner for Imports Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a scanner that extracts "internal" project imports from Zig source files using the Zig AST.

**Architecture:** Use `std.zig.Ast` to parse source code, traverse the AST nodes to find `@import` builtin calls, and extract their string literal arguments. Filter for internal paths (local files/directories).

**Tech Stack:** Zig 0.16.0 (`std.zig.Ast`)

---

### Task 1: Setup Test File

**Files:**
- Create: `src/analyser/scanner_test.zig`

- [ ] **Step 1: Write initial failing tests**

```zig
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

    const imports = try scanner.scanZigImports(allocator, source);
    
    // Should only contain internal imports
    try testing.expectEqual(@as(usize, 3), imports.items.len);
    try testing.expectEqualStrings("common.zig", imports.items[0]);
    try testing.expectEqualStrings("./core/injector.zig", imports.items[1]);
    try testing.expectEqualStrings("../resolver.zig", imports.items[2]);
}

test "scanZigImports: handle .S files" {
    const source =
        \\const syscalls = @import("core/syscall_stub.S");
    ;

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const imports = try scanner.scanZigImports(allocator, source);
    
    try testing.expectEqual(@as(usize, 1), imports.items.len);
    try testing.expectEqualStrings("core/syscall_stub.S", imports.items[0]);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `zig test src/analyser/scanner_test.zig`
Expected: FAIL (module 'scanner.zig' not found)

### Task 2: Implement scanZigImports

**Files:**
- Create: `src/analyser/scanner.zig`

- [ ] **Step 1: Write implementation**

```zig
const std = @import("std");
const Ast = std.zig.Ast;

pub fn scanZigImports(allocator: std.mem.Allocator, source: []const u8) !std.ArrayList([]const u8) {
    var ast = try Ast.parse(allocator, source[0..source.len :0], .zig);
    defer ast.deinit(allocator);

    var imports = std.ArrayList([]const u8).init(allocator);
    errdefer imports.deinit();

    var i: usize = 0;
    while (i < ast.nodes.len) : (i += 1) {
        const tag = ast.nodes.items(.tag)[i];
        if (tag == .builtin_call) {
            const data = ast.nodes.items(.data)[i];
            const params = ast.extra_data[data.lhs .. data.lhs + data.rhs];
            
            // @import builtin call
            const token_idx = ast.nodes.items(.main_token)[i];
            const builtin_name = ast.tokenSlice(token_idx);
            
            if (std.mem.eql(u8, builtin_name, "@import")) {
                if (params.len > 0) {
                    const param_node = params[0];
                    const param_tag = ast.nodes.items(.tag)[param_node];
                    
                    if (param_tag == .string_literal) {
                        const lit_token = ast.nodes.items(.main_token)[param_node];
                        const raw_lit = ast.tokenSlice(lit_token);
                        
                        // Strip quotes
                        if (raw_lit.len >= 2) {
                            const path = raw_lit[1 .. raw_lit.len - 1];
                            if (isInternalPath(path)) {
                                try imports.append(try allocator.dupe(u8, path));
                            }
                        }
                    }
                }
            }
        }
    }

    return imports;
}

fn isInternalPath(path: []const u8) bool {
    if (std.mem.startsWith(u8, path, "./") or std.mem.startsWith(u8, path, "../")) return true;
    if (std.mem.endsWith(u8, path, ".zig") or std.mem.endsWith(u8, path, ".S")) return true;
    // Check if it contains a slash but doesn't look like a package (vague heuristic but works for this project)
    if (std.mem.indexOfScalar(u8, path, '/') != null or std.mem.indexOfScalar(u8, path, '\\') != null) return true;
    return false;
}
```

- [ ] **Step 2: Run tests to verify it passes**

Run: `zig test src/analyser/scanner_test.zig`
Expected: PASS

- [ ] **Step 3: Commit**

```bash
git add src/analyser/scanner.zig src/analyser/scanner_test.zig
git commit -m "feat(analyser): implement Zig AST scanner for imports"
```
