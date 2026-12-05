const std = @import("std");
const Ast = std.zig.Ast;

/// Scans a Zig source file for @import builtin calls and returns a list of "internal" imports.
pub const IMPORT = struct {
    path: []const u8,
    alias: ?[]const u8,
};

pub const METADATA = struct {
    is_critical: bool = false,
    stage: ?u32 = null,
    note: ?[]const u8 = null,

    pub fn deinit(self: *METADATA, allocator: std.mem.Allocator) void {
        if (self.note) |n| allocator.free(n);
    }

    pub fn clone(self: METADATA, allocator: std.mem.Allocator) !METADATA {
        return .{
            .is_critical = self.is_critical,
            .stage = self.stage,
            .note = if (self.note) |n| try allocator.dupe(u8, n) else null,
        };
    }
};

pub fn scanZigImports(allocator: std.mem.Allocator, source: [:0]const u8) !std.ArrayList(IMPORT) {
    var ast = try Ast.parse(allocator, source, .zig);
    defer ast.deinit(allocator);

    var imports = std.ArrayList(IMPORT).empty;
    errdefer {
        for (imports.items) |item| {
            allocator.free(item.path);
            if (item.alias) |alias| allocator.free(alias);
        }
        imports.deinit(allocator);
    }

    const tags = ast.nodes.items(.tag);

    var i: usize = 0;
    while (i < ast.nodes.len) : (i += 1) {
        const node_idx: Ast.Node.Index = @enumFromInt(i);
        const tag = tags[i];

        if (tag == .simple_var_decl or tag == .local_var_decl) {
            const decl = ast.fullVarDecl(node_idx) orelse continue;
            if (decl.ast.init_node.unwrap()) |init_node| {
                if (try tryGetImportPath(allocator, ast, init_node)) |path| {
                    const alias = getVarDeclName(ast, decl);
                    try imports.append(allocator, .{ 
                        .path = path, 
                        .alias = try allocator.dupe(u8, alias) 
                    });
                    continue;
                }
            }
        }

        if (try tryGetImportPath(allocator, ast, node_idx)) |path| {
            var already_added = false;
            for (imports.items) |imp| {
                if (std.mem.eql(u8, imp.path, path)) {
                    already_added = true;
                    break;
                }
            }
            if (!already_added) {
                try imports.append(allocator, .{ .path = path, .alias = null });
            } else {
                allocator.free(path);
            }
        }
    }

    return imports;
}

fn tryGetImportPath(allocator: std.mem.Allocator, ast: Ast, node: Ast.Node.Index) !?[]const u8 {
    const tags = ast.nodes.items(.tag);
    const main_tokens = ast.nodes.items(.main_token);
    const tag = tags[@intFromEnum(node)];

    if (tag == .builtin_call or tag == .builtin_call_two or tag == .builtin_call_two_comma or tag == .builtin_call_comma) {
        const token_idx = main_tokens[@intFromEnum(node)];
        const builtin_name = ast.tokenSlice(token_idx);

        if (std.mem.eql(u8, builtin_name, "@import")) {
            var params_buf: [2]Ast.Node.Index = undefined;
            if (ast.builtinCallParams(&params_buf, node)) |params| {
                if (params.len > 0) {
                    const param_node = params[0];
                    const param_tag = tags[@intFromEnum(param_node)];

                    if (param_tag == .string_literal) {
                        const lit_token = main_tokens[@intFromEnum(param_node)];
                        const raw_lit = ast.tokenSlice(lit_token);
                        const path = try unescapeString(allocator, raw_lit);
                        if (isInternalPath(path)) {
                            return path;
                        } else {
                            allocator.free(path);
                        }
                    }
                }
            }
        }
    }
    return null;
}

fn unescapeString(allocator: std.mem.Allocator, raw: []const u8) ![]const u8 {
    if (raw.len < 2 or raw[0] != '\"' or raw[raw.len - 1] != '\"') {
        return error.InvalidStringLiteral;
    }
    
    const content = raw[1 .. raw.len - 1];
    
    if (std.mem.indexOfScalar(u8, content, '\\') == null) {
        return try allocator.dupe(u8, content);
    }

    var result = std.ArrayList(u8).empty;
    errdefer result.deinit(allocator);
    
    var j: usize = 0;
    while (j < content.len) {
        if (content[j] == '\\') {
            j += 1;
            if (j >= content.len) return error.InvalidEscapeSequence;
            switch (content[j]) {
                'n' => try result.append(allocator, '\n'),
                'r' => try result.append(allocator, '\r'),
                't' => try result.append(allocator, '\t'),
                '\\' => try result.append(allocator, '\\'),
                '\'' => try result.append(allocator, '\''),
                '\"' => try result.append(allocator, '\"'),
                'x' => {
                    if (j + 2 >= content.len) return error.InvalidEscapeSequence;
                    const hex = content[j + 1 .. j + 3];
                    const val = std.fmt.parseInt(u8, hex, 16) catch return error.InvalidEscapeSequence;
                    try result.append(allocator, val);
                    j += 2;
                },
                else => try result.append(allocator, content[j]),
            }
        } else {
            try result.append(allocator, content[j]);
        }
        j += 1;
    }
    return try result.toOwnedSlice(allocator);
}

fn isInternalPath(path: []const u8) bool {
    if (std.mem.startsWith(u8, path, "./") or std.mem.startsWith(u8, path, "../")) return true;
    if (std.mem.endsWith(u8, path, ".zig") or std.mem.endsWith(u8, path, ".S")) {
        if (std.mem.startsWith(u8, path, "std") or std.mem.startsWith(u8, path, "builtin")) {
            return false;
        }
        return true;
    }
    return false;
}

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
            _ = parts.next(); 
            while (parts.next()) |sym| {
                try symbols.append(allocator, try allocator.dupe(u8, sym));
            }
        }
    }
    return symbols;
}

pub const ALIAS = struct {
    name: []const u8,
    target: []const u8,
};

pub fn scanZigAliases(allocator: std.mem.Allocator, source: [:0]const u8) !std.ArrayList(ALIAS) {
    var ast = try Ast.parse(allocator, source, .zig);
    defer ast.deinit(allocator);

    var aliases = std.ArrayList(ALIAS).empty;
    errdefer {
        for (aliases.items) |a| {
            allocator.free(a.name);
            allocator.free(a.target);
        }
        aliases.deinit(allocator);
    }

    const tags = ast.nodes.items(.tag);

    var i: usize = 0;
    while (i < ast.nodes.len) : (i += 1) {
        const node_idx: Ast.Node.Index = @enumFromInt(i);
        const tag = tags[i];

        if (tag == .simple_var_decl or tag == .local_var_decl) {
            const decl = ast.fullVarDecl(node_idx) orelse continue;
            const name = getVarDeclName(ast, decl);

            if (decl.ast.init_node.unwrap()) |init_node| {
                if (try resolveNamespace(allocator, ast, init_node)) |target| {
                    try aliases.append(allocator, .{
                        .name = try allocator.dupe(u8, name),
                        .target = target,
                    });
                }
            }
        }
    }
    return aliases;
}

pub fn scanZigDefinitions(allocator: std.mem.Allocator, source: [:0]const u8) !std.ArrayList([]const u8) {
    var ast = try Ast.parse(allocator, source, .zig);
    defer ast.deinit(allocator);

    var definitions = std.ArrayList([]const u8).empty;
    errdefer {
        for (definitions.items) |item| allocator.free(item);
        definitions.deinit(allocator);
    }

    const tags = ast.nodes.items(.tag);
    const data = ast.nodes.items(.data);

    var i: usize = 0;
    while (i < ast.nodes.len) : (i += 1) {
        const node_idx: Ast.Node.Index = @enumFromInt(i);
        const tag = tags[i];

        if (tag == .fn_proto or tag == .fn_proto_multi or tag == .fn_proto_one or tag == .fn_proto_simple) {
            var buffer: [1]Ast.Node.Index = undefined;
            if (ast.fullFnProto(&buffer, node_idx)) |proto| {
                if (proto.name_token) |name_token| {
                    const name = ast.tokenSlice(name_token);
                    try definitions.append(allocator, try allocator.dupe(u8, name));
                }
            }
        } else if (tag == .simple_var_decl or tag == .local_var_decl) {
            const decl = ast.fullVarDecl(node_idx) orelse continue;
            var is_public = false;
            if (decl.visib_token) |vis| {
                if (std.mem.eql(u8, ast.tokenSlice(vis), "pub")) is_public = true;
            }

            if (is_public) {
                const name = getVarDeclName(ast, decl);
                try definitions.append(allocator, try allocator.dupe(u8, name));
            } else if (decl.ast.init_node.unwrap()) |init_node| {
                if (isFunctionValue(tags, data, init_node)) {
                    const name = getVarDeclName(ast, decl);
                    try definitions.append(allocator, try allocator.dupe(u8, name));
                }
            }
        }
    }

    return definitions;
}

/// Tells whether a declaration's initializer is a function value.
/// `const f = fn() void {};` does not parse as a function node: Zig reads the
/// signature `fn() void` and the body `{}` as two nodes, so the initializer is a
/// `struct_init_one` whose type expression is the function prototype.
fn isFunctionValue(tags: []const Ast.Node.Tag, data: []const Ast.Node.Data, node: Ast.Node.Index) bool {
    return switch (tags[@intFromEnum(node)]) {
        .fn_proto, .fn_proto_multi, .fn_proto_one, .fn_proto_simple, .fn_decl => true,
        .struct_init_one, .struct_init_one_comma => blk: {
            const type_expr = data[@intFromEnum(node)].node_and_opt_node[0];
            break :blk switch (tags[@intFromEnum(type_expr)]) {
                .fn_proto, .fn_proto_multi, .fn_proto_one, .fn_proto_simple => true,
                else => false,
            };
        },
        else => false,
    };
}

fn getVarDeclName(ast: Ast, decl: anytype) []const u8 {
    var name_token = decl.ast.mut_token + 1;
    const token_tags = ast.tokens.items(.tag);
    while (name_token < token_tags.len and token_tags[name_token] != .identifier) : (name_token += 1) {}
    if (name_token < token_tags.len) {
        return ast.tokenSlice(name_token);
    }
    return "unknown";
}

pub const CALL_SITE = struct {
    caller: []const u8,
    callee: []const u8,
    namespace: ?[]const u8,
};

pub fn scanZigCalls(allocator: std.mem.Allocator, source: [:0]const u8) !std.ArrayList(CALL_SITE) {
    var ast = try Ast.parse(allocator, source, .zig);
    defer ast.deinit(allocator);

    var calls = std.ArrayList(CALL_SITE).empty;
    errdefer {
        for (calls.items) |call| {
            allocator.free(call.caller);
            allocator.free(call.callee);
            if (call.namespace) |ns| allocator.free(ns);
        }
        calls.deinit(allocator);
    }

    const tags = ast.nodes.items(.tag);
    const main_tokens = ast.nodes.items(.main_token);
    const data = ast.nodes.items(.data);

    var current_caller: ?[]const u8 = null;
    var caller_last_token: Ast.TokenIndex = 0;

    var i: usize = 0;
    while (i < ast.nodes.len) : (i += 1) {
        const node_idx: Ast.Node.Index = @enumFromInt(i);
        const tag = tags[i];
        const main_token = main_tokens[i];

        if (current_caller != null and main_token > caller_last_token) {
            current_caller = null;
        }

        var proto_node: ?Ast.Node.Index = null;
        if (tag == .fn_proto or tag == .fn_proto_multi or tag == .fn_proto_one or tag == .fn_proto_simple) {
            proto_node = node_idx;
        } else if (tag == .fn_decl) {
            proto_node = data[i].node_and_node.@"0";
        }

        if (proto_node) |pn| {
            var buffer: [1]Ast.Node.Index = undefined;
            if (ast.fullFnProto(&buffer, pn)) |proto| {
                if (proto.name_token) |name_token| {
                    current_caller = ast.tokenSlice(name_token);
                    caller_last_token = ast.lastToken(node_idx);
                }
            }
        } else if (tag == .call or tag == .call_comma or tag == .call_one or tag == .call_one_comma) {
            if (current_caller) |caller| {
                var lhs: Ast.Node.Index = undefined;
                if (tag == .call or tag == .call_comma) {
                    lhs = data[@intFromEnum(node_idx)].node_and_extra.@"0";
                } else {
                    lhs = data[@intFromEnum(node_idx)].node_and_opt_node.@"0";
                }

                const lhs_tag = tags[@intFromEnum(lhs)];

                if (lhs_tag == .identifier) {
                    const callee = ast.tokenSlice(main_tokens[@intFromEnum(lhs)]);
                    if (std.mem.startsWith(u8, callee, "@") or std.mem.eql(u8, callee, "dbg")) continue;

                    try calls.append(allocator, .{
                        .caller = try allocator.dupe(u8, caller),
                        .callee = try allocator.dupe(u8, callee),
                        .namespace = null,
                    });
                } else if (lhs_tag == .field_access) {
                    const field_lhs = data[@intFromEnum(lhs)].node_and_token.@"0";
                    const field_rhs_token = data[@intFromEnum(lhs)].node_and_token.@"1";
                    const callee = ast.tokenSlice(field_rhs_token);
                    
                    if (std.mem.eql(u8, callee, "dbg")) continue;

                    if (try resolveNamespace(allocator, ast, field_lhs)) |ns| {
                        if (std.mem.startsWith(u8, ns, "std")) {
                            allocator.free(ns);
                            continue;
                        }

                        try calls.append(allocator, .{
                            .caller = try allocator.dupe(u8, caller),
                            .callee = try allocator.dupe(u8, callee),
                            .namespace = ns,
                        });
                    } else {
                        try calls.append(allocator, .{
                            .caller = try allocator.dupe(u8, caller),
                            .callee = try allocator.dupe(u8, callee),
                            .namespace = null,
                        });
                    }
                }
            }
        }
    }

    return calls;
}

fn resolveNamespace(allocator: std.mem.Allocator, ast: Ast, node: Ast.Node.Index) !?[]const u8 {
    const tags = ast.nodes.items(.tag);
    const main_tokens = ast.nodes.items(.main_token);
    const data = ast.nodes.items(.data);

    if (tags[@intFromEnum(node)] == .identifier) {
        return try allocator.dupe(u8, ast.tokenSlice(main_tokens[@intFromEnum(node)]));
    } else if (tags[@intFromEnum(node)] == .field_access) {
        const lhs = data[@intFromEnum(node)].node_and_token.@"0";
        const rhs_token = data[@intFromEnum(node)].node_and_token.@"1";
        const rhs_name = ast.tokenSlice(rhs_token);
        
        if (try resolveNamespace(allocator, ast, lhs)) |prefix| {
            defer allocator.free(prefix);
            return try std.fmt.allocPrint(allocator, "{s}.{s}", .{ prefix, rhs_name });
        }
    }
    return null;
}

pub const FLOW_NODE = struct {
    type: enum { call, loop },
    label: []const u8,
    namespace: ?[]const u8 = null,
    callee: ?[]const u8 = null,
    children: std.ArrayList(FLOW_NODE),

    pub fn deinit(self: *FLOW_NODE, allocator: std.mem.Allocator) void {
        allocator.free(self.label);
        if (self.namespace) |ns| allocator.free(ns);
        if (self.callee) |c| allocator.free(c);
        for (self.children.items) |*child| {
            child.deinit(allocator);
        }
        self.children.deinit(allocator);
    }
};

pub fn scanZigFlow(allocator: std.mem.Allocator, source: [:0]const u8, fn_name: []const u8) !?FLOW_NODE {
    var ast = try Ast.parse(allocator, source, .zig);
    defer ast.deinit(allocator);

    const tags = ast.nodes.items(.tag);
    const data = ast.nodes.items(.data);

    // 1. Find the target function declaration
    var fn_idx: ?Ast.Node.Index = null;
    var i: usize = 0;
    while (i < ast.nodes.len) : (i += 1) {
        const node_idx: Ast.Node.Index = @enumFromInt(i);
        const tag = tags[i];

        if (tag == .fn_decl) {
            const proto_node = data[i].node_and_node.@"0";
            var buffer: [1]Ast.Node.Index = undefined;
            if (ast.fullFnProto(&buffer, proto_node)) |proto| {
                if (proto.name_token) |name_token| {
                    const name = ast.tokenSlice(name_token);
                    if (std.mem.eql(u8, name, fn_name)) {
                        fn_idx = node_idx;
                        break;
                    }
                }
            }
        }
    }

    if (fn_idx) |idx| {
        _ = idx;
    } else {
        return null;
    }

    const body_node = data[@intFromEnum(fn_idx.?)].node_and_node.@"1";

    if (@intFromEnum(body_node) == 0) return null;

    var root = FLOW_NODE{
        .type = .call,
        .label = try allocator.dupe(u8, fn_name),
        .children = std.ArrayList(FLOW_NODE).empty,
    };

    try scanBlockFlow(allocator, ast, body_node, &root.children);

    return root;
}

fn scanBlockFlow(allocator: std.mem.Allocator, ast: Ast, block_node: Ast.Node.Index, results: *std.ArrayList(FLOW_NODE)) std.mem.Allocator.Error!void {
    const tags = ast.nodes.items(.tag);
    const tag = tags[@intFromEnum(block_node)];

    if (tag == .block or tag == .block_semicolon or tag == .block_two or tag == .block_two_semicolon) {
        var buffer: [2]Ast.Node.Index = undefined;
        const statements = ast.blockStatements(&buffer, block_node) orelse &.{};
        for (statements) |stmt| {
            try scanStatementFlow(allocator, ast, stmt, results);
        }
    } else {
        try scanStatementFlow(allocator, ast, block_node, results);
    }
}

fn scanStatementFlow(allocator: std.mem.Allocator, ast: Ast, stmt: Ast.Node.Index, results: *std.ArrayList(FLOW_NODE)) std.mem.Allocator.Error!void {
    const tags = ast.nodes.items(.tag);
    const data = ast.nodes.items(.data);
    const main_tokens = ast.nodes.items(.main_token);
    const tag = tags[@intFromEnum(stmt)];

    if (tag == .call or tag == .call_comma or tag == .call_one or tag == .call_one_comma) {
        var lhs: Ast.Node.Index = undefined;
        if (tag == .call or tag == .call_comma) {
            lhs = data[@intFromEnum(stmt)].node_and_extra.@"0";
        } else {
            lhs = data[@intFromEnum(stmt)].node_and_opt_node.@"0";
        }

        const lhs_tag = tags[@intFromEnum(lhs)];
        if (lhs_tag == .identifier) {
            const callee = ast.tokenSlice(main_tokens[@intFromEnum(lhs)]);
            if (std.mem.startsWith(u8, callee, "@") or std.mem.eql(u8, callee, "dbg")) return;
            try results.append(allocator, .{
                .type = .call,
                .label = try allocator.dupe(u8, callee),
                .callee = try allocator.dupe(u8, callee),
                .children = std.ArrayList(FLOW_NODE).empty,
            });
        } else if (lhs_tag == .field_access) {
            const field_lhs = data[@intFromEnum(lhs)].node_and_token.@"0";
            const field_rhs_token = data[@intFromEnum(lhs)].node_and_token.@"1";
            const callee = ast.tokenSlice(field_rhs_token);
            if (std.mem.eql(u8, callee, "dbg")) return;

            if (try resolveNamespace(allocator, ast, field_lhs)) |ns| {
                if (std.mem.startsWith(u8, ns, "std")) {
                    allocator.free(ns);
                    return;
                }
                const label = std.fmt.allocPrint(allocator, "{s}.{s}", .{ ns, callee }) catch return error.OutOfMemory;
                try results.append(allocator, .{
                    .type = .call,
                    .label = label,
                    .namespace = ns,
                    .callee = try allocator.dupe(u8, callee),
                    .children = std.ArrayList(FLOW_NODE).empty,
                });
            }
        }
    } else if (tag == .while_simple or tag == .while_cont or tag == .for_simple) {
        const body = data[@intFromEnum(stmt)].node_and_node.@"1";
        var loop_node = FLOW_NODE{
            .type = .loop,
            .label = try allocator.dupe(u8, "LOOP"),
            .children = std.ArrayList(FLOW_NODE).empty,
        };
        try scanBlockFlow(allocator, ast, body, &loop_node.children);
        try results.append(allocator, loop_node);
    } else if (tag == .if_simple) {
        const then_body = data[@intFromEnum(stmt)].node_and_node.@"0";
        const else_body = data[@intFromEnum(stmt)].node_and_node.@"1";
        try scanBlockFlow(allocator, ast, then_body, results);
        if (@intFromEnum(else_body) != 0) {
            try scanBlockFlow(allocator, ast, else_body, results);
        }
    }
}

pub fn scanZigMetadata(allocator: std.mem.Allocator, source: [:0]const u8) !std.StringHashMap(METADATA) {
    var metadata_map = std.StringHashMap(METADATA).init(allocator);
    errdefer {
        var it = metadata_map.iterator();
        while (it.next()) |entry| {
            var m = entry.value_ptr;
            m.deinit(allocator);
            allocator.free(entry.key_ptr.*);
        }
        metadata_map.deinit();
    }

    var ast = try Ast.parse(allocator, source, .zig);
    defer ast.deinit(allocator);

    const tags = ast.nodes.items(.tag);

    var current_meta = METADATA{};
    var meta_pending = false;

    var line_it = std.mem.splitScalar(u8, source, '\n');
    var current_line_start: usize = 0;
    
    while (line_it.next()) |line| {
        const next_line_start = current_line_start + line.len + 1;
        const trimmed = std.mem.trim(u8, line, " \t\r");
        
        if (std.mem.startsWith(u8, trimmed, "//@")) {
            meta_pending = true;
            if (std.mem.eql(u8, trimmed, "//@critical")) {
                current_meta.is_critical = true;
            } else if (std.mem.startsWith(u8, trimmed, "//@stage:")) {
                const stage_str = std.mem.trim(u8, trimmed["//@stage:".len..], " ");
                current_meta.stage = std.fmt.parseInt(u32, stage_str, 10) catch null;
            } else if (std.mem.startsWith(u8, trimmed, "//@note:")) {
                const note_str = std.mem.trim(u8, trimmed["//@note:".len..], " ");
                if (current_meta.note) |old| allocator.free(old);
                current_meta.note = try allocator.dupe(u8, note_str);
            } else if (std.mem.eql(u8, trimmed, "//@file:critical")) {
                var m = try current_meta.clone(allocator);
                m.is_critical = true;
                try metadata_map.put(try allocator.dupe(u8, "__FILE__"), m);
            }
        } else if (trimmed.len > 0 and !std.mem.startsWith(u8, trimmed, "//")) {
            if (meta_pending) {
                var i: usize = 0;
                while (i < ast.nodes.len) : (i += 1) {
                    const node_idx: Ast.Node.Index = @enumFromInt(i);
                    const token_idx = ast.nodes.items(.main_token)[i];
                    const token_start = ast.tokens.items(.start)[token_idx];
                    
                    if (token_start >= current_line_start and token_start < next_line_start) {
                        const tag = tags[i];
                        var name: ?[]const u8 = null;

                        if (tag == .fn_proto or tag == .fn_proto_multi or tag == .fn_proto_one or tag == .fn_proto_simple) {
                            var buffer: [1]Ast.Node.Index = undefined;
                            if (ast.fullFnProto(&buffer, node_idx)) |proto| {
                                if (proto.name_token) |name_token| {
                                    name = ast.tokenSlice(name_token);
                                }
                            }
                        } else if (tag == .simple_var_decl or tag == .local_var_decl) {
                            const decl = ast.fullVarDecl(node_idx) orelse continue;
                            name = getVarDeclName(ast, decl);
                        }

                        if (name) |n| {
                            try metadata_map.put(try allocator.dupe(u8, n), try current_meta.clone(allocator));
                            current_meta.deinit(allocator);
                            current_meta = METADATA{};
                            meta_pending = false;
                            break;
                        }
                    }
                }
            }
        }
        current_line_start = next_line_start;
    }

    current_meta.deinit(allocator);
    return metadata_map;
}
