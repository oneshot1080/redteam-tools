const std = @import("std");
const graph = @import("src/analyser/graph.zig");
const crawler = @import("src/analyser/crawler.zig");
const scanner = @import("src/analyser/scanner.zig");

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const io = init.io;

    // Default parameters
    var root_file: []const u8 = "agent.zig";
    var output_base: []const u8 = "project-graph";
    
    var opt_files = false;
    var opt_funcs = false;
    var opt_tree = false;
    var opt_onboard = false;
    var opt_flow = false;
    var opt_all = true;

    // Simple arg parsing for Zig 0.16.0
    const args = try init.minimal.args.toSlice(allocator);
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--root") or std.mem.eql(u8, args[i], "-r")) {
            i += 1;
            if (i < args.len) root_file = args[i];
        } else if (std.mem.eql(u8, args[i], "--output") or std.mem.eql(u8, args[i], "-o")) {
            i += 1;
            if (i < args.len) output_base = args[i];
        } else if (std.mem.eql(u8, args[i], "--files")) {
            opt_files = true; opt_all = false;
        } else if (std.mem.eql(u8, args[i], "--funcs")) {
            opt_funcs = true; opt_all = false;
        } else if (std.mem.eql(u8, args[i], "--tree") or std.mem.eql(u8, args[i], "-t")) {
            opt_tree = true; opt_all = false;
        } else if (std.mem.eql(u8, args[i], "--onboard")) {
            opt_onboard = true; opt_all = false;
        } else if (std.mem.eql(u8, args[i], "--flow") or std.mem.eql(u8, args[i], "-f")) {
            opt_flow = true; opt_all = false;
        } else if (std.mem.eql(u8, args[i], "--help") or std.mem.eql(u8, args[i], "-h")) {
            try printHelp(io);
            return;
        }
    }

    if (opt_all) {
        opt_files = true;
        opt_funcs = true;
        opt_tree = true;
        opt_onboard = true;
        opt_flow = true;
    }

    std.debug.print("[*] Starting analysis from root: {s}\n", .{root_file});

    var g = graph.GRAPH.init(allocator);
    
    var c = crawler.CRAWLER.init(allocator, io, &g);
    defer c.deinit();

    c.crawl(root_file) catch |err| {
        std.debug.print("[!] Error during crawl: {any}\n", .{err});
        return err;
    };

    std.debug.print("[*] Analysis complete. Found {} nodes and {} links.\n", .{ g.nodes.count(), g.links.items.len });

    const cwd = std.Io.Dir.cwd();

    if (opt_files) {
        const path = try std.fmt.allocPrint(allocator, "{s}-architecture.dot", .{output_base});
        {
            const file = try cwd.createFile(io, path, .{});
            defer file.close(io);
            var buf: [4096]u8 = undefined;
            var w = file.writer(io, &buf);
            try g.exportToDot(&w.interface, .deps);
            try w.flush();
        }
        std.debug.print("[+] Saved file-level graph to: {s}\n", .{path});
        renderDot(allocator, io, path) catch |err| {
            std.debug.print("[!] Failed to render PNG for {s}: {any}\n", .{path, err});
        };
    }

    if (opt_funcs) {
        const path = try std.fmt.allocPrint(allocator, "{s}-implementation.dot", .{output_base});
        {
            const file = try cwd.createFile(io, path, .{});
            defer file.close(io);
            var buf: [4096]u8 = undefined;
            var w = file.writer(io, &buf);
            try g.exportToDot(&w.interface, .calls);
            try w.flush();
        }
        std.debug.print("[+] Saved function-level graph to: {s}\n", .{path});
        renderDot(allocator, io, path) catch |err| {
            std.debug.print("[!] Failed to render PNG for {s}: {any}\n", .{path, err});
        };
    }

    if (opt_tree) {
        const path = try std.fmt.allocPrint(allocator, "{s}-execution-tree.dot", .{output_base});
        {
            const file = try cwd.createFile(io, path, .{});
            defer file.close(io);
            var buf: [4096]u8 = undefined;
            var w = file.writer(io, &buf);
            try g.exportTreeToDot(&w.interface, root_file);
            try w.flush();
        }
        std.debug.print("[+] Saved execution tree to: {s}\n", .{path});
        renderDot(allocator, io, path) catch |err| {
            std.debug.print("[!] Failed to render PNG for {s}: {any}\n", .{path, err});
        };
        
        std.debug.print("\n--- Project Tree ---\n", .{});
        var visited = std.StringHashMap(void).init(allocator);
        defer {
            var vit = visited.keyIterator();
            while (vit.next()) |k| allocator.free(k.*);
            visited.deinit();
        }
        const stdout = std.Io.File.stdout();
        var stdout_buf: [4096]u8 = undefined;
        var sw = stdout.writer(io, &stdout_buf);
        try g.printTree(&sw.interface, root_file, "", true, &visited);
        try sw.flush();
        std.debug.print("--------------------\n", .{});
    }

    if (opt_onboard) {
        const path = try std.fmt.allocPrint(allocator, "{s}-onboarding.dot", .{output_base});
        {
            const file = try cwd.createFile(io, path, .{});
            defer file.close(io);
            var buf: [4096]u8 = undefined;
            var w = file.writer(io, &buf);
            try g.exportToDot(&w.interface, .onboard);
            try w.flush();
        }
        std.debug.print("[+] Saved onboarding map to: {s}\n", .{path});
        renderDot(allocator, io, path) catch |err| {
            std.debug.print("[!] Failed to render PNG for {s}: {any}\n", .{path, err});
        };
    }

    if (opt_flow) {
        const root_path = try std.fs.path.resolve(allocator, &.{root_file});
        defer allocator.free(root_path);
        
        const file_handle = try cwd.openFile(io, root_path, .{});
        defer file_handle.close(io);
        
        const content = try allocator.alloc(u8, try file_handle.length(io));
        defer allocator.free(content);
        _ = try cwd.readFile(io, root_path, content);
        const content_z = try allocator.dupeZ(u8, content);
        defer allocator.free(content_z);

        var flow = try scanner.scanZigFlow(allocator, content_z, "OpenProject");
        if (flow == null) {
            flow = try scanner.scanZigFlow(allocator, content_z, "main");
        }

        if (flow) |*f| {
            defer f.deinit(allocator);
            const path = try std.fmt.allocPrint(allocator, "{s}-flow.dot", .{output_base});
            {
                const file = try cwd.createFile(io, path, .{});
                defer file.close(io);
                var buf: [4096]u8 = undefined;
                var w = file.writer(io, &buf);
                try g.exportLogicalFlowToDot(&w.interface, f.*);
                try w.flush();
            }
            std.debug.print("[+] Saved logical flow map to: {s}\n", .{path});
            renderDot(allocator, io, path) catch |err| {
                std.debug.print("[!] Failed to render PNG for {s}: {any}\n", .{path, err});
            };
        }
    }
}

fn renderDot(allocator: std.mem.Allocator, io: std.Io, dot_path: []const u8) !void {
    const png_path = try std.fmt.allocPrint(allocator, "{s}.png", .{dot_path[0 .. dot_path.len - 4]});
    defer allocator.free(png_path);

    const dot_exe = "C:\\Program Files\\Graphviz\\bin\\dot.exe";
    
    const result = try std.process.run(allocator, io, .{
        .argv = &.{ dot_exe, "-Tpng", dot_path, "-o", png_path },
    });
    defer {
        allocator.free(result.stdout);
        allocator.free(result.stderr);
    }
    
    switch (result.term) {
        .exited => |code| {
            if (code == 0) {
                std.debug.print("[*] Automatically rendered: {s}\n", .{png_path});
            } else {
                std.debug.print("[!] dot exited with code {}\n", .{code});
                if (result.stderr.len > 0) {
                    std.debug.print("    Error: {s}\n", .{result.stderr});
                }
            }
        },
        else => |t| std.debug.print("[!] dot process failed: {any}\n", .{t}),
    }
}

fn printHelp(io: std.Io) !void {
    const help_text = 
        \\Zig Project Analyser v1.2.0
        \\Usage: analyse_tool [options]
        \\
        \\Default (no options): Generates all diagrams.
        \\
        \\Options:
        \\  -r, --root <file>    Starting entry point (default: agent.zig)
        \\  -o, --output <name>  Base name for output files (default: project-graph)
        \\  --files              Generate file-level architecture graph
        \\  --funcs              Generate function-level implementation graph
        \\  --tree, -t           Generate execution tree and print to console
        \\  --onboard            Generate onboarding map (highlights critical paths)
        \\  --flow, -f           Generate logical flow map (spine & branches)
        \\  -h, --help           Display this help message
        \\
    ;
    const stdout = std.Io.File.stdout();
    var buf: [4096]u8 = undefined;
    var w = stdout.writer(io, &buf);
    try w.interface.writeAll(help_text);
    try w.flush();
}
