const std = @import("std");
const Allocator = std.mem.Allocator;
const scanner = @import("scanner.zig");

pub const NODE_TYPE = enum { zig, @"asm" };

pub const METADATA = struct {
    is_critical: bool = false,
    stage: ?u32 = null,
    note: ?[]const u8 = null,

    pub fn deinit(self: *METADATA, allocator: Allocator) void {
        if (self.note) |n| allocator.free(n);
    }

    pub fn clone(self: METADATA, allocator: Allocator) !METADATA {
        return .{
            .is_critical = self.is_critical,
            .stage = self.stage,
            .note = if (self.note) |n| try allocator.dupe(u8, n) else null,
        };
    }
};

/// A symbol belongs to the graph once it is stored here: `name` must be memory
/// the graph's allocator owns, because `GRAPH.deinit` frees it. Use
/// `GRAPH.addSymbol` (it duplicates the name) instead of appending to
/// `NODE.symbols` by hand, or a string literal reaches `free` and trips
/// "Invalid free".
pub const SYMBOL = struct {
    name: []const u8,
    metadata: METADATA,
};

pub const NODE = struct {
    id: []const u8,
    type: NODE_TYPE,
    symbols: std.ArrayList(SYMBOL),
    metadata: METADATA,
};

pub const LINK = struct {
    source_file: []const u8,
    source_fn: ?[]const u8,
    target_file: []const u8,
    target_fn: ?[]const u8,
    type: enum { import, call },
    metadata: METADATA,
};

pub const EXPORT_MODE = enum { deps, calls, tree, onboard };

pub const GRAPH = struct {
    allocator: Allocator,
    nodes: std.StringHashMap(NODE),
    links: std.ArrayList(LINK),

    pub fn init(allocator: Allocator) GRAPH {
        return .{
            .allocator = allocator,
            .nodes = std.StringHashMap(NODE).init(allocator),
            .links = std.ArrayList(LINK).empty,
        };
    }

    pub fn deinit(self: *GRAPH) void {
        var it = self.nodes.iterator();
        while (it.next()) |entry| {
            var node = entry.value_ptr;
            self.allocator.free(node.id);
            for (node.symbols.items) |*sym| {
                self.allocator.free(sym.name);
                sym.metadata.deinit(self.allocator);
            }
            node.symbols.deinit(self.allocator);
            node.metadata.deinit(self.allocator);
        }
        self.nodes.deinit();

        for (self.links.items) |*link| {
            self.allocator.free(link.source_file);
            if (link.source_fn) |fn_name| self.allocator.free(fn_name);
            self.allocator.free(link.target_file);
            if (link.target_fn) |fn_name| self.allocator.free(fn_name);
            link.metadata.deinit(self.allocator);
        }
        self.links.deinit(self.allocator);
    }

    pub fn addNode(self: *GRAPH, id: []const u8, node_type: NODE_TYPE) !void {
        if (self.nodes.get(id)) |_| return;

        const id_copy = try self.allocator.dupe(u8, id);
        errdefer self.allocator.free(id_copy);

        try self.nodes.put(id_copy, .{
            .id = id_copy,
            .type = node_type,
            .symbols = std.ArrayList(SYMBOL).empty,
            .metadata = .{},
        });
    }

    pub fn addSymbol(self: *GRAPH, file_id: []const u8, name: []const u8, metadata: METADATA) !void {
        if (self.nodes.getPtr(file_id)) |node| {
            try node.symbols.append(self.allocator, .{
                .name = try self.allocator.dupe(u8, name),
                .metadata = try metadata.clone(self.allocator),
            });
        }
    }

    pub fn setNodeMetadata(self: *GRAPH, file_id: []const u8, metadata: METADATA) !void {
        if (self.nodes.getPtr(file_id)) |node| {
            node.metadata.deinit(self.allocator);
            node.metadata = try metadata.clone(self.allocator);
        }
    }

    pub fn addLink(self: *GRAPH, source_file: []const u8, source_fn: ?[]const u8, target_file: []const u8, target_fn: ?[]const u8, link_type: anytype) !void {
        // Normalize paths for comparison
        const sf_norm = try self.allocator.dupe(u8, source_file);
        defer self.allocator.free(sf_norm);
        for (sf_norm) |*c| if (c.* == '\\') {
            c.* = '/';
        };

        const tf_norm = try self.allocator.dupe(u8, target_file);
        defer self.allocator.free(tf_norm);
        for (tf_norm) |*c| if (c.* == '\\') {
            c.* = '/';
        };

        // Check for duplicates
        for (self.links.items) |link| {
            if (link.type == link_type and
                std.mem.eql(u8, link.source_file, sf_norm) and
                std.mem.eql(u8, link.target_file, tf_norm))
            {
                const sfn_match = if (link.source_fn) |lsfn| (if (source_fn) |sfn| std.mem.eql(u8, lsfn, sfn) else false) else (source_fn == null);
                const tfn_match = if (link.target_fn) |ltfn| (if (target_fn) |tfn| std.mem.eql(u8, ltfn, tfn) else false) else (target_fn == null);

                if (sfn_match and tfn_match) return; // Duplicate found
            }
        }

        const sf_copy = try self.allocator.dupe(u8, sf_norm);
        errdefer self.allocator.free(sf_copy);
        const tf_copy = try self.allocator.dupe(u8, tf_norm);
        errdefer self.allocator.free(tf_copy);

        try self.links.append(self.allocator, .{
            .source_file = sf_copy,
            .source_fn = if (source_fn) |s| try self.allocator.dupe(u8, s) else null,
            .target_file = tf_copy,
            .target_fn = if (target_fn) |t| try self.allocator.dupe(u8, t) else null,
            .type = link_type,
            .metadata = .{},
        });
    }

    pub fn exportToDot(self: *GRAPH, writer: anytype, mode: EXPORT_MODE) !void {
        try writer.writeAll("digraph project_graph {\n");
        
        // Tối ưu tỷ lệ khung hình (16:13 = ~0.8125)
        try writer.writeAll("  ratio=0.8125;\n");
        try writer.writeAll("  size=\"16,13!\";\n");
        try writer.writeAll("  rankdir=LR;\n");
        try writer.writeAll("  node [shape=box, fontname=\"Consolas\", fontsize=10];\n");
        try writer.writeAll("  edge [fontname=\"Consolas\", fontsize=8];\n");
        try writer.writeAll("  compound=true;\n");
        try writer.writeAll("  ranksep=1.0;\n");
        try writer.writeAll("  nodesep=0.4;\n");
        try writer.writeAll("  splines=polyline;\n");
        try writer.writeAll("  overlap=false;\n");
        try writer.writeAll("  margin=0.5;\n");

        // Xác định tập hợp các node cần hiển thị trong chế độ onboard
        var visible_nodes = std.StringHashMap(void).init(self.allocator);
        defer visible_nodes.deinit();
        
        var visible_symbols = std.StringHashMap(void).init(self.allocator);
        defer visible_symbols.deinit();

        if (mode == .onboard) {
            // Bước 1: Tìm tất cả critical symbols
            var node_it = self.nodes.iterator();
            while (node_it.next()) |entry| {
                const file_id = entry.key_ptr.*;
                const node = entry.value_ptr.*;
                if (node.metadata.is_critical) {
                    try visible_nodes.put(file_id, {});
                }
                for (node.symbols.items) |sym| {
                    if (sym.metadata.is_critical) {
                        try visible_nodes.put(file_id, {});
                        const sym_id = try std.fmt.allocPrint(self.allocator, "{s}:{s}", .{file_id, sym.name});
                        try visible_symbols.put(sym_id, {});
                    }
                }
            }
            
            // Bước 2: Tìm các symbols kết nối trực tiếp đến critical symbols
            for (self.links.items) |link| {
                const src_id = if (link.source_fn) |f| try std.fmt.allocPrint(self.allocator, "{s}:{s}", .{link.source_file, f}) else try self.allocator.dupe(u8, link.source_file);
                defer self.allocator.free(src_id);
                const tgt_id = if (link.target_fn) |f| try std.fmt.allocPrint(self.allocator, "{s}:{s}", .{link.target_file, f}) else try self.allocator.dupe(u8, link.target_file);
                defer self.allocator.free(tgt_id);

                if (visible_symbols.contains(src_id) or visible_symbols.contains(tgt_id)) {
                    try visible_nodes.put(link.source_file, {});
                    try visible_nodes.put(link.target_file, {});
                    if (!visible_symbols.contains(src_id)) try visible_symbols.put(try self.allocator.dupe(u8, src_id), {});
                    if (!visible_symbols.contains(tgt_id)) try visible_symbols.put(try self.allocator.dupe(u8, tgt_id), {});
                }
            }
        }

        var node_it = self.nodes.iterator();
        var cluster_id: usize = 0;
        while (node_it.next()) |entry| {
            const file_id = entry.key_ptr.*;
            const node = entry.value_ptr.*;

            if (mode == .onboard and !visible_nodes.contains(file_id)) continue;

            const project_tag = "malware-dev-zig/";
            const label = if (std.mem.indexOf(u8, file_id, project_tag)) |idx|
                file_id[idx + project_tag.len ..]
            else
                file_id;

            if (mode == .calls or mode == .onboard) {
                try writer.print("  subgraph cluster_{} {{\n", .{cluster_id});
                try writer.print("    label=\"{s}\";\n", .{label});
                try writer.writeAll("    style=filled;\n");
                try writer.writeAll("    color=lightgrey;\n");
                try writer.writeAll("    node [style=filled, fillcolor=white];\n");
                
                const file_fill = if (node.metadata.is_critical) "salmon" else "lightblue";
                const file_pen = if (node.metadata.is_critical) "3" else "1";
                try writer.print("    \"{s}\" [label=\"[FILE]\", shape=component, fillcolor={s}, penwidth={s}];\n", .{file_id, file_fill, file_pen});
                
                for (node.symbols.items) |sym| {
                    // Lọc noise (utility functions)
                    if (std.mem.eql(u8, sym.name, "dbg")) continue;
                    
                    const sym_id = try std.fmt.allocPrint(self.allocator, "{s}:{s}", .{file_id, sym.name});
                    defer self.allocator.free(sym_id);
                    
                    if (mode == .onboard and !visible_symbols.contains(sym_id)) continue;

                    const sym_fill = if (sym.metadata.is_critical) "salmon" else "white";
                    const sym_pen = if (sym.metadata.is_critical) "2" else "1";
                    const stage_label = if (sym.metadata.stage) |s| try std.fmt.allocPrint(self.allocator, " [S{}]", .{s}) else try self.allocator.dupe(u8, "");
                    defer self.allocator.free(stage_label);
                    
                    try writer.print("    \"{s}:{s}\" [label=\"{s}{s}\", fillcolor={s}, penwidth={s}];\n", .{file_id, sym.name, sym.name, stage_label, sym_fill, sym_pen});
                }
                try writer.writeAll("  }\n");
                cluster_id += 1;
            } else {
                const fill = if (node.metadata.is_critical) "salmon" else (if (node.type == .zig) "lightblue" else "lightgrey");
                const pen = if (node.metadata.is_critical) "3" else "1";
                try writer.print("  \"{s}\" [style=filled, fillcolor={s}, penwidth={s}, label=\"{s}\"];\n", .{ file_id, fill, pen, label });
            }
        }

        for (self.links.items) |link| {
            if (mode == .deps and link.type != .import) continue;

            const style = if (link.type == .import) "solid" else "dashed";
            const color = if (link.metadata.is_critical) "red" else "black";
            const pen = if (link.metadata.is_critical) "2" else "1";
            
            if (mode == .calls or mode == .onboard) {
                const src_id = if (link.source_fn) |f| 
                    try std.fmt.allocPrint(self.allocator, "{s}:{s}", .{link.source_file, f})
                else 
                    try self.allocator.dupe(u8, link.source_file);
                defer self.allocator.free(src_id);

                const tgt_id = if (link.target_fn) |f| 
                    try std.fmt.allocPrint(self.allocator, "{s}:{s}", .{link.target_file, f})
                else 
                    try self.allocator.dupe(u8, link.target_file);
                defer self.allocator.free(tgt_id);

                if (mode == .onboard) {
                    if (!visible_symbols.contains(src_id) and !visible_nodes.contains(src_id)) continue;
                    if (!visible_symbols.contains(tgt_id) and !visible_nodes.contains(tgt_id)) continue;
                }

                try writer.print("  \"{s}\" -> \"{s}\" [style={s}, color={s}, penwidth={s}];\n", .{ src_id, tgt_id, style, color, pen });
            } else {
                try writer.print("  \"{s}\" -> \"{s}\" [style={s}, color={s}, penwidth={s}];\n", .{ link.source_file, link.target_file, style, color, pen });
            }
        }

        try writer.writeAll("}\n");
    }

    pub fn exportTreeToDot(self: *GRAPH, writer: anytype, root_id: []const u8) !void {
        try writer.writeAll("digraph project_tree {\n");
        try writer.writeAll("  ratio=0.8125;\n");
        try writer.writeAll("  size=\"16,13!\";\n");
        try writer.writeAll("  rankdir=TB;\n");
        try writer.writeAll("  node [shape=record, fontname=\"Consolas\", fontsize=10];\n");
        try writer.writeAll("  edge [fontname=\"Consolas\", fontsize=8];\n");
        try writer.writeAll("  nodesep=0.6;\n");
        try writer.writeAll("  ranksep=0.8;\n");

        const normalized_root = try self.allocator.dupe(u8, root_id);
        defer self.allocator.free(normalized_root);
        for (normalized_root) |*c| if (c.* == '\\') {
            c.* = '/';
        };

        var visited = std.StringHashMap(void).init(self.allocator);
        defer {
            var it = visited.keyIterator();
            while (it.next()) |k| self.allocator.free(k.*);
            visited.deinit();
        }

        var queue = std.ArrayList([]const u8).empty;
        defer {
            for (queue.items) |item| self.allocator.free(item);
            queue.deinit(self.allocator);
        }

        try queue.append(self.allocator, try self.allocator.dupe(u8, normalized_root));
        try visited.put(try self.allocator.dupe(u8, normalized_root), {});

        var head: usize = 0;
        while (head < queue.items.len) : (head += 1) {
            const current = queue.items[head];
            const node_info = self.nodes.get(current);

            const is_critical = if (node_info) |n| n.metadata.is_critical else false;
            const color = if (node_info) |n| (if (n.metadata.is_critical) "salmon" else (if (n.type == .zig) "lightblue" else "lightgrey")) else "white";
            const border = if (std.mem.eql(u8, current, normalized_root)) "gold" else (if (is_critical) "red" else "black");
            const penwidth = if (std.mem.eql(u8, current, normalized_root)) "3" else (if (is_critical) "2" else "1");

            try writer.print("  \"{s}\" [style=filled, fillcolor={s}, color={s}, penwidth={s}, label=\"{{ {s} | ", .{ current, color, border, penwidth, current });
            if (node_info) |n| {
                for (n.symbols.items, 0..) |sym, i| {
                    if (i > 0) try writer.writeAll("\\n");
                    const sym_crit = if (sym.metadata.is_critical) " (!)" else "";
                    const sym_stage = if (sym.metadata.stage) |s| try std.fmt.allocPrint(self.allocator, " [S{}]", .{s}) else try self.allocator.dupe(u8, "");
                    defer self.allocator.free(sym_stage);
                    try writer.print("- {s}{s}{s}", .{sym.name, sym_crit, sym_stage});
                }
            }
            try writer.writeAll(" }}\"];\n");
            
            for (self.links.items) |link| {
                if (link.type == .import and std.mem.eql(u8, link.source_file, current)) {
                    if (!visited.contains(link.target_file)) {
                        const target_copy = try self.allocator.dupe(u8, link.target_file);
                        try visited.put(target_copy, {});
                        try queue.append(self.allocator, try self.allocator.dupe(u8, link.target_file));
                        
                        try writer.print("  \"{s}\" -> \"{s}\" [style=solid];\n", .{ current, link.target_file });
                    }
                }
            }
        }

        try writer.writeAll("}\n");
    }

    pub fn exportLogicalFlowToDot(self: *GRAPH, writer: anytype, flow: scanner.FLOW_NODE) !void {
        try writer.writeAll("digraph logical_flow {\n");
        try writer.writeAll("  ratio=0.8125;\n");
        try writer.writeAll("  size=\"16,13!\";\n");
        try writer.writeAll("  rankdir=TB;\n");
        try writer.writeAll("  node [fontname=\"Consolas\", fontsize=10, shape=box];\n");
        try writer.writeAll("  edge [fontname=\"Consolas\", fontsize=8];\n");
        try writer.writeAll("  nodesep=0.5;\n");
        try writer.writeAll("  ranksep=0.5;\n");
        
        var node_count: usize = 0;
        _ = try self.renderFlowNodes(writer, flow.children, null, &node_count, true);
        
        try writer.writeAll("}\n");
    }

    fn renderFlowNodes(self: *GRAPH, writer: anytype, nodes: std.ArrayList(scanner.FLOW_NODE), parent_id: ?[]const u8, count: *usize, is_spine: bool) ![]const u8 {
        _ = is_spine;
        var last_node_id: ?[]const u8 = if (parent_id) |pid| try self.allocator.dupe(u8, pid) else null;
        defer if (last_node_id) |lid| self.allocator.free(lid);

        for (nodes.items) |node| {
            const current_id = try std.fmt.allocPrint(self.allocator, "node_{}", .{count.*});
            count.* += 1;
            defer self.allocator.free(current_id);

            if (node.type == .loop) {
                try writer.print("  {s} [label=\"{s}\", shape=doublecircle, style=filled, fillcolor=lightyellow];\n", .{ current_id, node.label });
                
                if (last_node_id) |lid| {
                    try writer.print("  {s} -> {s} [weight=10];\n", .{ lid, current_id });
                }

                const last_child_id = try self.renderFlowNodes(writer, node.children, current_id, count, false);
                defer self.allocator.free(last_child_id);
                
                if (last_node_id) |lid| self.allocator.free(lid);
                last_node_id = try self.allocator.dupe(u8, current_id);
            } else {
                var is_crit = false;
                var target_file: ?[]const u8 = null;
                
                if (node.callee) |callee| {
                    var nit = self.nodes.iterator();
                    outer: while (nit.next()) |entry| {
                        for (entry.value_ptr.symbols.items) |sym| {
                            if (std.mem.eql(u8, sym.name, callee)) {
                                target_file = entry.key_ptr.*;
                                is_crit = sym.metadata.is_critical;
                                break :outer;
                            }
                        }
                    }
                }

                const fill = if (is_crit) "salmon" else "white";
                const pen = if (is_crit) "2" else "1";
                try writer.print("  {s} [label=\"{s}\", style=filled, fillcolor={s}, penwidth={s}];\n", .{ current_id, node.label, fill, pen });

                if (last_node_id) |lid| {
                    try writer.print("  {s} -> {s} [weight=10];\n", .{ lid, current_id });
                }

                if (target_file) |tf| {
                    const branch_id = try std.fmt.allocPrint(self.allocator, "branch_{}", .{count.*});
                    count.* += 1;
                    defer self.allocator.free(branch_id);
                    
                    const project_tag = "malware-dev-zig/";
                    const short_tf = if (std.mem.indexOf(u8, tf, project_tag)) |idx| tf[idx + project_tag.len ..] else tf;

                    try writer.print("  {s} [label=\"{s}\", shape=note, fontsize=8, color=grey];\n", .{ branch_id, short_tf });
                    try writer.print("  {s} -> {s} [style=dashed, color=grey, constraint=false];\n", .{ current_id, branch_id });
                }

                if (last_node_id) |lid| self.allocator.free(lid);
                last_node_id = try self.allocator.dupe(u8, current_id);
            }
        }
        return try self.allocator.dupe(u8, last_node_id orelse (if (parent_id) |pid| pid else ""));
    }

    pub fn printTree(self: *GRAPH, writer: anytype, root_id: []const u8, indent: []const u8, is_last: bool, visited: *std.StringHashMap(void)) !void {
        const normalized_root = try self.allocator.dupe(u8, root_id);
        defer self.allocator.free(normalized_root);
        for (normalized_root) |*c| if (c.* == '\\') {
            c.* = '/';
        };

        const prefix = if (is_last) "`-- " else "|-- ";
        
        const node_info = self.nodes.get(normalized_root);
        const crit_marker = if (node_info) |n| (if (n.metadata.is_critical) " (!)" else "") else "";
        const stage_marker = if (node_info) |n| (if (n.metadata.stage) |s| try std.fmt.allocPrint(self.allocator, " [S{}]", .{s}) else try self.allocator.dupe(u8, "")) else try self.allocator.dupe(u8, "");
        defer self.allocator.free(stage_marker);

        try writer.print("{s}{s}{s}{s}{s}\n", .{ indent, prefix, normalized_root, crit_marker, stage_marker });

        if (visited.contains(normalized_root)) return;
        try visited.put(try self.allocator.dupe(u8, normalized_root), {});

        var children = std.ArrayList([]const u8).empty;
        defer {
            for (children.items) |child| self.allocator.free(child);
            children.deinit(self.allocator);
        }

        for (self.links.items) |link| {
            if (std.mem.eql(u8, link.source_file, normalized_root) and link.type == .import) {
                var already_in = false;
                for (children.items) |child| {
                    if (std.mem.eql(u8, child, link.target_file)) {
                        already_in = true;
                        break;
                    }
                }
                if (!already_in) {
                    try children.append(self.allocator, try self.allocator.dupe(u8, link.target_file));
                }
            }
        }

        const new_indent = try std.fmt.allocPrint(self.allocator, "{s}{s}", .{ indent, if (is_last) "    " else "|   " });
        defer self.allocator.free(new_indent);

        for (children.items, 0..) |child, i| {
            try self.printTree(writer, child, new_indent, i == children.items.len - 1, visited);
        }
    }
};
