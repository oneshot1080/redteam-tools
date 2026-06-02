# Spec: Zig Project Analyser

**Date:** 2026-06-01
**Status:** Draft
**Topic:** Recursive AST-based project analysis with caching and graph output.

## 1. Overview
A CLI tool designed to map the architectural flow of a Zig project. It recursively scans for imports and internal function calls, starting from a primary entry point (`agent.zig`). It bridges the gap between Zig source code and Assembly (`.S`) stubs, producing both JSON and Graphviz `.dot` representations.

## 2. Requirements
- **Recursive Scan:** Start from a root file and follow `@import` chains.
- **Internal Only:** Focus on project files; ignore standard library/external packages.
- **Function Mapping:** Identify calls to functions defined within the project.
- **ASM Support:** Detect `extern` calls in Zig that resolve to symbols in Assembly files.
- **Incremental Caching:** Use a cache file to avoid re-parsing unchanged files (based on `mtime` and content hash).
- **Dual Output:** Generate `<name>.json` (data) and `<name>.dot` (visual).
- **CLI Utility:** A standalone executable with fully documented parameters.

## 3. Architecture

### 3.1 Components
- **Crawl Engine:** Uses a work-queue to discover files. It maintains a set of "visited" files to prevent infinite loops.
- **Zig Scanner (`std.zig.Ast`):**
    - Parses `.zig` files into AST.
    - Extracts `FnProto` for definitions.
    - Extracts `builtin_call` nodes for `@import`.
    - Extracts `call` nodes and resolves their targets.
- **ASM Scanner:**
    - Line-by-line parsing of `.S` files.
    - Identifies exported symbols (`.global`, `.globl`, or simple labels).
- **Graph Resolver:**
    - Matches calls to their definitions across different files.
    - Builds the directed graph of dependencies and invocations.
- **Cache Layer:**
    - Stores a map of `file_path -> { mtime, hash, scan_results }`.
    - On start, loads the cache and only invokes scanners for "dirty" files.

### 3.2 Data Schema (JSON)
```json
{
  "nodes": [
    { "id": "path/to/file", "type": "zig|asm", "symbols": ["fn1", "fn2"] }
  ],
  "links": [
    { "source": "caller_id", "target": "callee_id", "type": "import|call", "symbol": "optional_fn_name" }
  ]
}
```

## 4. CLI Interface

### 4.1 Parameters
| Param | Long Flag | Description | Default |
| :--- | :--- | :--- | :--- |
| `-r` | `--root` | Starting entry point file. | `agent.zig` |
| `-o` | `--output` | Base name for output files. | `project-graph` |
| `-c` | `--cache` | Path to the cache JSON. | `.analyser-cache.json` |
| `-v` | `--verbose` | Log progress to stderr. | `false` |
| `-h` | `--help` | Display usage and examples. | N/A |

### 4.2 Success Criteria
1. The tool successfully generates a `project-graph.dot` that can be rendered by Graphviz.
2. The `project-graph.json` contains a complete list of all internal function calls.
3. Re-running the tool on an unchanged codebase takes < 1 second due to caching.

## 5. Implementation Notes (Zig 0.16.0)
- Use `std.zig.Ast` for parsing.
- Use `std.fs.File.stat` for `mtime` checks.
- Use `std.crypto.hash.sha2.Sha256` for content hashing.
- Standard libraries: `std.json` for cache/output, `std.Io` for file operations.
