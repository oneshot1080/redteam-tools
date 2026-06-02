const std = @import("std");
const scanner = @import("scanner.zig");
const graph = @import("graph.zig");
const GRAPH = graph.GRAPH;

pub const CRAWLER = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    g: *GRAPH,
    visited: std.StringHashMap(void),
    file_exports: std.StringHashMap(std.StringHashMap([]const u8)),

    pub fn init(allocator: std.mem.Allocator, io: std.Io, g: *GRAPH) CRAWLER {
        return .{
            .allocator = allocator,
            .io = io,
            .g = g,
            .visited = std.StringHashMap(void).init(allocator),
            .file_exports = std.StringHashMap(std.StringHashMap([]const u8)).init(allocator),
        };
    }

    pub fn deinit(self: *CRAWLER) void {
        var vit = self.visited.keyIterator();
        while (vit.next()) |key| self.allocator.free(key.*);
        self.visited.deinit();

        var eit = self.file_exports.iterator();
        while (eit.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            var mit = entry.value_ptr.iterator();
            while (mit.next()) |me| {
                self.allocator.free(me.key_ptr.*);
                self.allocator.free(me.value_ptr.*);
            }
            entry.value_ptr.deinit();
        }
        self.file_exports.deinit();
    }

    pub fn crawl(self: *CRAWLER, file_path: []const u8) !void {
        const resolved_path = try std.fs.path.resolve(self.allocator, &.{file_path});
        for (resolved_path) |*c| if (c.* == '\\') {
            c.* = '/';
        };
        
        if (self.visited.contains(resolved_path)) {
            self.allocator.free(resolved_path);
            return;
        }
        try self.visited.put(resolved_path, {});

        const cwd = std.Io.Dir.cwd();
        var file = try cwd.openFile(self.io, resolved_path, .{});
        defer file.close(self.io);

        const file_len = try file.length(self.io);
        const content = try self.allocator.alloc(u8, file_len);
        defer self.allocator.free(content);
        _ = try cwd.readFile(self.io, resolved_path, content);

        if (std.mem.endsWith(u8, resolved_path, ".zig")) {
            try self.g.addNode(resolved_path, .zig);
            const content_z = try self.allocator.dupeZ(u8, content);
            defer self.allocator.free(content_z);

            // 0. Extract metadata
            var metadata_map = try scanner.scanZigMetadata(self.allocator, content_z);
            defer {
                var it = metadata_map.iterator();
                while (it.next()) |entry| {
                    var m = entry.value_ptr;
                    m.deinit(self.allocator);
                    self.allocator.free(entry.key_ptr.*);
                }
                metadata_map.deinit();
            }

            if (metadata_map.get("__FILE__")) |file_meta| {
                try self.g.setNodeMetadata(resolved_path, .{
                    .is_critical = file_meta.is_critical,
                    .stage = file_meta.stage,
                    .note = file_meta.note, // Note: reference is copied, scanner will free its copy but graph will clone later if needed. 
                    // Actually, GRAPH.setNodeMetadata calls clone() so it's safe.
                });
            }

            // 1. Extract and store exports
            var definitions = try scanner.scanZigDefinitions(self.allocator, content_z);
            defer {
                for (definitions.items) |item| self.allocator.free(item);
                definitions.deinit(self.allocator);
            }

            for (definitions.items) |def| {
                const sym_meta = metadata_map.get(def) orelse scanner.METADATA{};
                try self.g.addSymbol(resolved_path, def, .{
                    .is_critical = sym_meta.is_critical,
                    .stage = sym_meta.stage,
                    .note = sym_meta.note,
                });
            }

            // 2. Map imports and aliases locally
            var alias_map = std.StringHashMap([]const u8).init(self.allocator);
            defer {
                var it = alias_map.iterator();
                while (it.next()) |entry| {
                    self.allocator.free(entry.key_ptr.*);
                    self.allocator.free(entry.value_ptr.*);
                }
                alias_map.deinit();
            }

            var exports = std.StringHashMap([]const u8).init(self.allocator);
            errdefer exports.deinit();

            var imports = try scanner.scanZigImports(self.allocator, content_z);
            defer {
                for (imports.items) |item| {
                    self.allocator.free(item.path);
                    if (item.alias) |a| self.allocator.free(a);
                }
                imports.deinit(self.allocator);
            }

            const dir = std.fs.path.dirname(resolved_path) orelse ".";
            for (imports.items) |imp| {
                const joined_path = try std.fs.path.join(self.allocator, &.{ dir, imp.path });
                defer self.allocator.free(joined_path);
                const next_path = try std.fs.path.resolve(self.allocator, &.{joined_path});
                for (next_path) |*c| if (c.* == '\\') {
                    c.* = '/';
                };

                if (imp.alias) |alias| {
                    try alias_map.put(try self.allocator.dupe(u8, alias), try self.allocator.dupe(u8, next_path));
                    // Track as export if it was 'pub const' (scanner needs to support this, but we'll assume for now or fallback)
                }

                try self.g.addLink(resolved_path, null, next_path, null, .import);
                try self.crawl(next_path);
                self.allocator.free(next_path);
            }

            var internal_aliases = try scanner.scanZigAliases(self.allocator, content_z);
            defer {
                for (internal_aliases.items) |a| {
                    self.allocator.free(a.name);
                    self.allocator.free(a.target);
                }
                internal_aliases.deinit(self.allocator);
            }
            for (internal_aliases.items) |a| {
                try alias_map.put(try self.allocator.dupe(u8, a.name), try self.allocator.dupe(u8, a.target));
            }

            // Fill export map for this file
            // Note: This is simplified. We should ideally store if a symbol is an import alias.
            for (definitions.items) |def| {
                // If it's an alias, use its target
                if (alias_map.get(def)) |target| {
                    try exports.put(try self.allocator.dupe(u8, def), try self.allocator.dupe(u8, target));
                } else {
                    try exports.put(try self.allocator.dupe(u8, def), try self.allocator.dupe(u8, resolved_path));
                }
            }
            try self.file_exports.put(try self.allocator.dupe(u8, resolved_path), exports);

            // 3. Extract and resolve calls
            var calls = try scanner.scanZigCalls(self.allocator, content_z);
            defer {
                for (calls.items) |call| {
                    self.allocator.free(call.caller);
                    self.allocator.free(call.callee);
                    if (call.namespace) |ns| self.allocator.free(ns);
                }
                calls.deinit(self.allocator);
            }

            for (calls.items) |call| {
                const target_file = if (call.namespace) |ns| self.resolveNamespaceRecursive(resolved_path, ns, &alias_map) else null;

                if (target_file) |tf| {
                    try self.g.addLink(resolved_path, call.caller, tf, call.callee, .call);
                } else {
                    const target_name = if (call.namespace) |ns|
                        try std.fmt.allocPrint(self.allocator, "{s}.{s}", .{ ns, call.callee })
                    else
                        try self.allocator.dupe(u8, call.callee);
                    defer self.allocator.free(target_name);
                    try self.g.addLink(resolved_path, call.caller, target_name, call.callee, .call);
                }
            }
        } else if (std.mem.endsWith(u8, resolved_path, ".S")) {
            try self.g.addNode(resolved_path, .@"asm");
            var symbols = try scanner.scanAsmSymbols(self.allocator, content);
            defer {
                for (symbols.items) |item| self.allocator.free(item);
                symbols.deinit(self.allocator);
            }
            for (symbols.items) |sym| {
                try self.g.addSymbol(resolved_path, sym, .{});
            }
        }
    }

    fn resolveNamespaceRecursive(self: *CRAWLER, current_file: []const u8, ns: []const u8, alias_map: *const std.StringHashMap([]const u8)) ?[]const u8 {
        // 1. Direct lookup in local alias map
        if (alias_map.get(ns)) |target| {
            if (std.mem.indexOfScalar(u8, target, '/') != null) {
                // It's already a resolved path
                return target;
            }
            // It's another alias or symbol in the same file
            return self.resolveComplexNamespace(current_file, target);
        }

        // 2. Handle nested namespace like "root.common"
        if (std.mem.indexOfScalar(u8, ns, '.')) |_| {
            return self.resolveComplexNamespace(current_file, ns);
        }

        // 3. Maybe it's a global symbol or another file's export?
        // Check if the current file exports this symbol (unlikely to help with call resolution unless it's a re-export)
        return null;
    }

    fn resolveComplexNamespace(self: *CRAWLER, current_file: []const u8, ns: []const u8) ?[]const u8 {
        var it = std.mem.splitScalar(u8, ns, '.');
        const first = it.next() orelse return null;

        // Base case: find where 'first' comes from
        var base_path: ?[]const u8 = null;
        
        // Check local exports of current file (aliases)
        if (self.file_exports.get(current_file)) |exports| {
            if (exports.get(first)) |target| {
                if (std.mem.indexOfScalar(u8, target, '/') != null) {
                    base_path = target;
                }
            }
        }

        if (base_path == null) return null;

        // Recursive resolution through file_exports
        var current_base = base_path.?;
        while (it.next()) |part| {
            if (self.file_exports.get(current_base)) |exports| {
                if (exports.get(part)) |target| {
                    if (std.mem.indexOfScalar(u8, target, '/') != null) {
                        current_base = target;
                        continue;
                    }
                }
            }
            // If we can't resolve further, assume the current_base is the file
            break;
        }

        return current_base;
    }
};
