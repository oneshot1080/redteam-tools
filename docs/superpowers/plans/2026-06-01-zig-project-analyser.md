# Zig Project Analyser Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a CLI tool that recursively scans Zig files for imports and internal function calls, using caching for efficiency and outputting JSON/DOT graphs.

**Architecture:** A modular pipeline consisting of a Recursive Crawler, an AST-based Scanner for Zig, a Symbol-based Scanner for ASM, a Graph Resolver for cross-file links, and a JSON Cache Layer.

**Tech Stack:** Zig 0.16.0, `std.zig.Ast`, `std.json`, `std.crypto.hash.sha2.Sha256`.

---

## Phase 1: Core Data Structures & Graph Engine

### Task 1: Define Graph Nodes and Edges
**Files:**
- Create: `src/analyser/graph.zig`
- Test: `src/analyser/graph_test.zig`

- [ ] **Step 1: Write the failing test**
```zig
const std = @import("std");
const graph = @import("graph.zig");

test "graph node creation" {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var g = graph.Graph.init(allocator);
    try g.addNode("agent.zig", .zig);
    try g.addNode("stub.S", .asm);

    try std.testing.expectEqual(@as(usize, 2), g.nodes.count());
}
```

- [ ] **Step 2: Run test to verify it fails**
Run: `zig test src/analyser/graph_test.zig`
Expected: FAIL (graph.zig not found)

- [ ] **Step 3: Write minimal implementation**
```zig
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const NodeType = enum { zig, asm };

pub const Node = struct {
    id: []const u8,
    type: NodeType,
    symbols: std.ArrayList([]const u8),
};

pub const Graph = struct {
    allocator: Allocator,
    nodes: std.StringHashMap(Node),

    pub fn init(allocator: Allocator) Graph {
        return .{
            .allocator = allocator,
            .nodes = std.StringHashMap(Node).init(allocator),
        };
    }

    pub fn addNode(self: *Graph, id: []const u8, node_type: NodeType) !void {
        const id_copy = try self.allocator.dupe(u8, id);
        try self.nodes.put(id_copy, .{
            .id = id_copy,
            .type = node_type,
            .symbols = std.ArrayList([]const u8){},
        });
    }
};
```

- [ ] **Step 4: Run test to verify it passes**
Run: `zig test src/analyser/graph_test.zig`
Expected: PASS

- [ ] **Step 5: Commit**
```bash
git add src/analyser/graph.zig src/analyser/graph_test.zig
git commit -m "feat(analyser): add core graph data structures"
```

---

## Phase 2: Scanners (Zig & ASM)

### Task 2: Implement Zig AST Scanner for Imports
**Files:**
- Create: `src/analyser/scanner.zig`
- Test: `src/analyser/scanner_test.zig`

- [ ] **Step 1: Write the failing test**
```zig
const std = @import("std");
const scanner = @import("scanner.zig");

test "extract imports from zig source" {
    const source = "const std = @import(\"std\");\nconst math = @import(\"math.zig\");";
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var imports = try scanner.scanZigImports(allocator, source);
    defer imports.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 2), imports.items.len);
}
```

- [ ] **Step 2: Run test to verify it fails**
Run: `zig test src/analyser/scanner_test.zig`
Expected: FAIL

- [ ] **Step 3: Write minimal implementation**
```zig
const std = @import("std");
const Ast = std.zig.Ast;
const Allocator = std.mem.Allocator;

pub fn scanZigImports(allocator: Allocator, source: []const u8) !std.ArrayList([]const u8) {
    var ast = try Ast.parse(allocator, source[0..source.len :0], .zig);
    defer ast.deinit(allocator);

    var imports = std.ArrayList([]const u8){};
    const node_count = ast.nodes.len;
    var i: u32 = 0;
    while (i < node_count) : (i += 1) {
        const node_idx: Ast.Node.Index = @enumFromInt(i);
        const node_tag = ast.nodes.items(.tag)[i];

        if (node_tag == .builtin_call_two or node_tag == .builtin_call_two_comma or node_tag == .builtin_call) {
            const main_token = ast.nodes.items(.main_token)[i];
            const builtin_name = ast.tokenSlice(main_token);

            if (std.mem.eql(u8, builtin_name, "@import")) {
                var buffer: [2]Ast.Node.Index = undefined;
                if (ast.builtinCallParams(&buffer, node_idx)) |params| {
                    if (params.len > 0) {
                        const param_token = ast.nodes.items(.main_token)[@intFromEnum(params[0])];
                        const path = ast.tokenSlice(param_token);
                        // Strip quotes
                        if (path.len >= 2) {
                            try imports.append(allocator, try allocator.dupe(u8, path[1..path.len-1]));
                        }
                    }
                }
            }
        }
    }
    return imports;
}
```

- [ ] **Step 4: Run test to verify it passes**
Run: `zig test src/analyser/scanner_test.zig`
Expected: PASS

- [ ] **Step 5: Commit**
```bash
git add src/analyser/scanner.zig src/analyser/scanner_test.zig
git commit -m "feat(analyser): implement zig import scanner"
```

### Task 3: Implement ASM Symbol Scanner
**Files:**
- Modify: `src/analyser/scanner.zig`

- [ ] **Step 1: Write test for ASM scanning**
```zig
test "extract symbols from asm source" {
    const source = ".global _start\n_start:\n  nop\n.global syscall_stub\nsyscall_stub:";
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var symbols = try scanner.scanAsmSymbols(allocator, source);
    defer symbols.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 2), symbols.items.len);
}
```

- [ ] **Step 2: Run test to verify it fails**
Expected: FAIL (scanAsmSymbols not defined)

- [ ] **Step 3: Implement scanAsmSymbols**
```zig
pub fn scanAsmSymbols(allocator: Allocator, source: []const u8) !std.ArrayList([]const u8) {
    var symbols = std.ArrayList([]const u8){};
    var lines = std.mem.split(u8, source, "\n");
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (std.mem.startsWith(u8, trimmed, ".global") or std.mem.startsWith(u8, trimmed, ".globl")) {
            var parts = std.mem.tokenize(u8, trimmed, " \t");
            _ = parts.next(); // skip .global
            if (parts.next()) |sym| {
                try symbols.append(allocator, try allocator.dupe(u8, sym));
            }
        }
    }
    return symbols;
}
```

- [ ] **Step 4: Run test to verify it passes**
Expected: PASS

- [ ] **Step 5: Commit**
```bash
git commit -am "feat(analyser): implement asm symbol scanner"
```

---

## Phase 3: Recursive Crawler & Resolution

### Task 4: Implement Crawler Logic
**Files:**
- Create: `src/analyser/crawler.zig`

- [ ] **Step 1: Define Crawler structure and discovery logic**
```zig
const std = @import("std");
const scanner = @import("scanner.zig");
const Graph = @import("graph.zig").Graph;

pub const Crawler = struct {
    allocator: std.mem.Allocator,
    graph: *Graph,
    visited: std.StringHashMap(void),

    pub fn init(allocator: std.mem.Allocator, graph: *Graph) Crawler {
        return .{
            .allocator = allocator,
            .graph = graph,
            .visited = std.StringHashMap(void).init(allocator),
        };
    }

    pub fn crawl(self: *Crawler, file_path: []const u8) !void {
        if (self.visited.contains(file_path)) return;
        try self.visited.put(try self.allocator.dupe(u8, file_path), {});

        const source = try std.fs.cwd().readFileAlloc(self.allocator, file_path, 1024 * 1024);
        defer self.allocator.free(source);

        if (std.mem.endsWith(u8, file_path, ".zig")) {
            try self.graph.addNode(file_path, .zig);
            const imports = try scanner.scanZigImports(self.allocator, source);
            for (imports.items) |imp| {
                // Resolve path (simplified for internal only)
                if (std.mem.endsWith(u8, imp, ".zig") or std.mem.endsWith(u8, imp, ".S")) {
                     try self.crawl(imp);
                }
            }
        } else if (std.mem.endsWith(u8, file_path, ".S")) {
            try self.graph.addNode(file_path, .asm);
        }
    }
};
```

---

## Phase 4: Cache & CLI Interface

### Task 5: Implement Cache Persistence
**Files:**
- Create: `src/analyser/cache.zig`

### Task 6: Final CLI Tool and DOT Export
**Files:**
- Create: `analyse_tool.zig` (The final executable)

- [ ] **Step 1: Implement main with documented params using std.process.Init**
- [ ] **Step 2: Add DOT export logic to graph.zig**

---

## Final Verification
1. Build tool: `zig build-exe analyse_tool.zig -O ReleaseSafe`
2. Run on project: `./analyse_tool --root agent.zig --output analysis`
3. Check `analysis.json` and `analysis.dot` for correctness.
