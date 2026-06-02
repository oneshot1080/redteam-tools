const std = @import("std");
const stack_spoof = @import("src/evasion/stack_spoof.zig");
const common = @import("src/common.zig");
const hashes = @import("src/definitions/HASHES.zig");
const resolver = @import("src/resolver.zig");

pub fn main() !void {
    std.debug.print("=== Deep Stack Spoofing Verification Tool ===\n", .{});

    // Case 1: Deep Synthetic Stack Setup
    std.debug.print("\n[Case 1] Initializing Deep Synthetic Stack...\n", .{});
    var spoof_data = std.mem.zeroes(stack_spoof.SpoofData);
    
    stack_spoof.setupSyntheticStack(&spoof_data) catch |err| {
        std.debug.print("[!] Setup failed: {any}\n", .{err});
        return;
    };

    printSpoofData(&spoof_data);

    // Case 2: Diversification Test
    std.debug.print("\n[Case 2] Deep Diversification Check (Running 3 times)...\n", .{});
    for (0..3) |i| {
        var data = std.mem.zeroes(stack_spoof.SpoofData);
        try stack_spoof.setupSyntheticStack(&data);
        std.debug.print("Run {d}: Depth={d}, Gadget=0x{X}, BottomFrame=0x{X}\n", .{
            i + 1, data.num_frames, data.gadget_ret, data.frames[data.num_frames-1].return_address
        });
    }

    // Case 3: Deep Stack Walk Simulation
    std.debug.print("\n[Case 3] Deep Synthetic Stack Visualization (Top to Bottom):\n", .{});
    std.debug.print("----------------------------------------------------------\n", .{});
    
    std.debug.print("[TOP]  Proxy Gadget Frame: {s}\n", .{try resolveSymbol(spoof_data.gadget_ret)});
    std.debug.print("       Size: 0x{X}\n", .{spoof_data.gadget_size});
    std.debug.print("         |\n", .{});
    std.debug.print("         v\n", .{});
    
    var i: usize = 0;
    while (i < spoof_data.num_frames) : (i += 1) {
        const frame = spoof_data.frames[i];
        const label = if (i == spoof_data.num_frames - 2) "BaseThreadInitThunk" 
                      else if (i == spoof_data.num_frames - 1) "RtlUserThreadStart"
                      else "Random Proxy Frame";
        
        std.debug.print("[{:2}]  {s:20}: {s}\n", .{ i, label, try resolveSymbol(frame.return_address) });
        std.debug.print("       Size: 0x{X}\n", .{frame.frame_size});
        std.debug.print("         |\n", .{});
        std.debug.print("         v\n", .{});
    }
    
    std.debug.print("[END]  Null Terminator (0x0)\n", .{});
    std.debug.print("----------------------------------------------------------\n", .{});

    std.debug.print("\n[*] Verification complete.\n", .{});
}

fn printSpoofData(data: *const stack_spoof.SpoofData) void {
    std.debug.print("SpoofData Layout (Depth={}):\n", .{data.num_frames});
    std.debug.print("  Fixup Label:   0x{X}\n", .{data.fixup});
    std.debug.print("  Original Ret:  0x{X}\n", .{data.original_return_addr});
    std.debug.print("  Proxy Gadget:  Ret=0x{X}, Size=0x{X}\n", .{data.gadget_ret, data.gadget_size});
    std.debug.print("  Total Frames in Array: {d}\n", .{data.num_frames});
}

fn resolveSymbol(addr: usize) ![]const u8 {
    const k32 = @intFromPtr(resolver.resolveModule(hashes.H_KERNEL32) orelse return "unknown");
    const ntdll = @intFromPtr(resolver.resolveModule(hashes.H_NTDLL) orelse return "unknown");
    const kbase = @intFromPtr(resolver.resolveModule(hashes.additiveHash("kernelbase.dll")) orelse return "unknown");

    if (addr >= ntdll and addr < ntdll + 0x2000000) {
        return try std.fmt.allocPrint(std.heap.page_allocator, "ntdll.dll+0x{X}", .{addr - ntdll});
    } else if (addr >= k32 and addr < k32 + 0x2000000) {
        return try std.fmt.allocPrint(std.heap.page_allocator, "kernel32.dll+0x{X}", .{addr - k32});
    } else if (addr >= kbase and addr < kbase + 0x2000000) {
        return try std.fmt.allocPrint(std.heap.page_allocator, "kernelbase.dll+0x{X}", .{addr - kbase});
    }
    return try std.fmt.allocPrint(std.heap.page_allocator, "0x{X}", .{addr});
}
