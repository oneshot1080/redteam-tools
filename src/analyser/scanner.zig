const std = @import("std");
const Ast = std.zig.Ast;

/// Scans a Zig source file for @import builtin calls and returns a list of "internal" imports.
/// Internal imports are defined as relative paths or paths ending in .zig/.S.
/// The caller is responsible for deinitializing the returned ArrayList and freeing each element.
pub fn scanZigImports(allocator: std.mem.Allocator, source: []const u8) !std.ArrayList([]const u8) {
    // Ast.parse requires a null-terminated string.
    const source_z = try allocator.dupeZ(u8, source);
    defer allocator.free(source_z);
    
    var ast = try Ast.parse(allocator, source_z, .zig);
    defer ast.deinit(allocator);

    var imports = std.ArrayList([]const u8).empty;
    errdefer {
        for (imports.items) |item| allocator.free(item);
        imports.deinit(allocator);
    }

    // Optimization: Access tags and tokens directly
    const tags = ast.nodes.items(.tag);
    const main_tokens = ast.nodes.items(.main_token);

    var i: usize = 0;
    while (i < ast.nodes.len) : (i += 1) {
        const node_idx: Ast.Node.Index = @enumFromInt(i);
        const tag = tags[i];
        
        // Strategic check: focus only on builtin calls which handle @import
        if (tag == .builtin_call or tag == .builtin_call_two or tag == .builtin_call_two_comma) {
            const token_idx = main_tokens[i];
            const builtin_name = ast.tokenSlice(token_idx);
            
            if (std.mem.eql(u8, builtin_name, "@import")) {
                var params_buf: [2]Ast.Node.Index = undefined;
                if (ast.builtinCallParams(&params_buf, node_idx)) |params| {
                    if (params.len > 0) {
                        const param_node = params[0];
                        const param_tag = tags[@intFromEnum(param_node)];
                        
                        if (param_tag == .string_literal) {
                            const lit_token = main_tokens[@intFromEnum(param_node)];
                            const raw_lit = ast.tokenSlice(lit_token);
                            
                            // Robustly handle string literals (unescaping)
                            const path = try unescapeString(allocator, raw_lit);
                            errdefer allocator.free(path);

                            if (isInternalPath(path)) {
                                try imports.append(allocator, path);
                            } else {
                                allocator.free(path);
                            }
                        }
                    }
                }
            }
        }
    }

    return imports;
}

/// Unescapes a Zig string literal.
/// Slicing [1..len-1] is insufficient as it fails to handle escape sequences.
fn unescapeString(allocator: std.mem.Allocator, raw: []const u8) ![]const u8 {
    if (raw.len < 2 or raw[0] != '\"' or raw[raw.len - 1] != '\"') {
        return error.InvalidStringLiteral;
    }
    
    const content = raw[1 .. raw.len - 1];
    
    // Fast path: no escape sequences
    if (std.mem.indexOfScalar(u8, content, '\\') == null) {
        return try allocator.dupe(u8, content);
    }

    var result = std.ArrayList(u8).empty;
    errdefer result.deinit(allocator);
    
    var i: usize = 0;
    while (i < content.len) {
        if (content[i] == '\\') {
            i += 1;
            if (i >= content.len) return error.InvalidEscapeSequence;
            switch (content[i]) {
                'n' => try result.append(allocator, '\n'),
                'r' => try result.append(allocator, '\r'),
                't' => try result.append(allocator, '\t'),
                '\\' => try result.append(allocator, '\\'),
                '\'' => try result.append(allocator, '\''),
                '\"' => try result.append(allocator, '\"'),
                'x' => {
                    if (i + 2 >= content.len) return error.InvalidEscapeSequence;
                    const hex = content[i + 1 .. i + 3];
                    const val = std.fmt.parseInt(u8, hex, 16) catch return error.InvalidEscapeSequence;
                    try result.append(allocator, val);
                    i += 2;
                },
                else => try result.append(allocator, content[i]), // Unknown escape, keep as is
            }
        } else {
            try result.append(allocator, content[i]);
        }
        i += 1;
    }
    return try result.toOwnedSlice(allocator);
}

/// Robustly determines if a path is "internal" to the project.
/// Relative paths and files ending in .zig/.S (excluding std/builtin) are internal.
fn isInternalPath(path: []const u8) bool {
    // Relative paths are always internal
    if (std.mem.startsWith(u8, path, "./") or std.mem.startsWith(u8, path, "../")) return true;
    
    // Files in the local project often omit the leading ./
    if (std.mem.endsWith(u8, path, ".zig") or std.mem.endsWith(u8, path, ".S")) {
        // Exclude common external package names that might appear as paths
        if (std.mem.startsWith(u8, path, "std") or std.mem.startsWith(u8, path, "builtin")) {
            return false;
        }
        return true;
    }
    
    return false;
}

/// Scans an assembly (.S) source file for global symbols exported via .global or .globl.
/// The caller is responsible for deinitializing the returned ArrayList and freeing each element.
pub fn scanAsmSymbols(allocator: std.mem.Allocator, source: []const u8) !std.ArrayList([]const u8) {
    var symbols = std.ArrayList([]const u8).empty;
    errdefer {
        for (symbols.items) |item| allocator.free(item);
        symbols.deinit(allocator);
    }
    
    var lines = std.mem.splitScalar(u8, source, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (std.mem.startsWith(u8, trimmed, ".global") or std.mem.startsWith(u8, trimmed, ".globl")) {
            var parts = std.mem.tokenizeAny(u8, trimmed, " \t,");
            _ = parts.next(); // skip .global / .globl
            while (parts.next()) |sym| {
                try symbols.append(allocator, try allocator.dupe(u8, sym));
            }
        }
    }
    return symbols;
}

