# Zig Project Analyser Enhancement: Function Calls & Path Fixes

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enhance the analyser to map function-level calls and fix path normalization issues (slashes).

**Architecture:** 
1.  **Normalization:** Use absolute paths resolved via `std.fs.path.resolve` for all node IDs.
2.  **Function Extraction:** Use `std.zig.Ast` to find `fn_proto` (definitions) and `call` (invocations).
3.  **Graph Expansion:** Edges will now be `(File, Function) -> (File, Function)`.

**Tech Stack:** Zig 0.16.0, `std.zig.Ast`.

---

## Task 1: Path Normalization Fix
**Files:**
- Modify: `src/analyser/crawler.zig`

- [ ] **Step 1: Update crawl function to use resolved paths consistently**
Ensure `resolved_path` is used for all lookups and node additions. Normalize slashes if necessary (though `resolve` usually handles this).

- [ ] **Step 2: Verify with current project**
Run: `./analyse_tool.exe -r agent.zig`
Check if nodes like `src/root.zig` and `.\src/root.zig` are now merged into one.

---

## Task 2: Extract Function Definitions
**Files:**
- Modify: `src/analyser/scanner.zig`
- Modify: `src/analyser/graph.zig`

- [ ] **Step 1: Add symbols to Node during Zig scan**
Update `scanZigImports` to also return (or have a sibling function) function definitions.
```zig
pub fn scanZigDefinitions(allocator: Allocator, source: []const u8) !std.ArrayList([]const u8) {
    // ... parse AST ...
    // ... look for .fn_proto ...
    // ... extract name ...
}
```

- [ ] **Step 2: Update GRAPH to store definitions**
Ensure `addNode` populates the `symbols` list for Zig files.

---

## Task 3: Extract Function Call Sites
**Files:**
- Modify: `src/analyser/scanner.zig`

- [ ] **Step 1: Implement `scanZigCalls`**
Identify call nodes and attempt to resolve the target function and its namespace.
```zig
pub const CALL_SITE = struct {
    caller: []const u8, // function name
    callee: []const u8, // function name
    namespace: ?[]const u8, // e.g. "std", "common"
};
```

---

## Task 4: Refine Graph Links
**Files:**
- Modify: `src/analyser/graph.zig`
- Modify: `analyse_tool.zig`

- [ ] **Step 1: Update LINK struct to include function names**
```zig
pub const LINK = struct {
    source_file: []const u8,
    source_fn: ?[]const u8,
    target_file: []const u8,
    target_fn: ?[]const u8,
    type: enum { import, call },
};
```

- [ ] **Step 2: Update DOT export to show function labels on edges**

---

## Final Verification
1. Run `./analyse_tool.exe --root agent.zig --output project-detailed`
2. Inspect `project-detailed.dot` for function-to-function links.
