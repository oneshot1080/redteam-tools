const std = @import("std");
const stack_spoof = @import("stack_spoof.zig");
const common = @import("../common.zig");
const hashes = @import("../definitions/HASHES.zig");
const resolver = @import("../resolver.zig");
const dbg = common.dbg;

/// Test tool to verify Stack Spoofing logic and visualize the synthetic stack.
pub fn main() !void {
    std.debug.print("=== Stack Spoofing Verification Tool ===\n", .{});

    // Case 1: Basic Synthetic Stack Setup
    std.debug.print("\n[Case 1] Initializing Synthetic Stack...\n", .{});
    var spoof_data = std.mem.zeroes(stack_spoof.SpoofData);
    
    stack_spoof.setupSyntheticStack(&spoof_data) catch |err| {
        std.debug.print("[!] Setup failed: {any}\n", .{err});
        return;
    };

    printSpoofData(&spoof_data);

    // Case 2: Diversification Test (Run multiple times to check randomness)
    std.debug.print("\n[Case 2] Diversification Check (Running 3 times)...\n", .{});
    for (0..3) |i| {
        var data = std.mem.zeroes(stack_spoof.SpoofData);
        try stack_spoof.setupSyntheticStack(&data);
        std.debug.print("Run {d}: Gadget=0x{X}, Frame0=0x{X}, Frame1=0x{X}\n", .{
            i + 1, data.gadget_ret, data.frame_0_ret, data.frame_1_ret
        });
    }

    // Case 3: Stack Walk Simulation (Visualize how an EDR would see the stack)
    std.debug.print("\n[Case 3] Synthetic Stack Visualization (Top to Bottom):\n", .{});
    std.debug.print("----------------------------------------------------------\n", .{});
    
    // In a real scenario, RSP would point to the first frame we pushed.
    // Let's trace the 'return addresses' from SpoofData in the order they'd appear on stack.
    
    std.debug.print("[TOP]  Proxy Gadget Frame: {s}\n", .{try resolveSymbol(spoof_data.gadget_ret)});
    std.debug.print("       Size: 0x{X}\n", .{spoof_data.gadget_size});
    std.debug.print("         |\n", .{});
    std.debug.print("         v\n", .{});
    
    std.debug.print("[MID]  BaseThreadInitThunk: {s}\n", .{try resolveSymbol(spoof_data.frame_1_ret)});
    std.debug.print("       Size: 0x{X}\n", .{spoof_data.frame_1_size});
    std.debug.print("         |\n", .{});
    std.debug.print("         v\n", .{});
    
    std.debug.print("[BOT]  RtlUserThreadStart:  {s}\n", .{try resolveSymbol(spoof_data.frame_0_ret)});
    std.debug.print("       Size: 0x{X}\n", .{spoof_data.frame_0_size});
    std.debug.print("         |\n", .{});
    std.debug.print("         v\n", .{});
    std.debug.print("[END]  Null Terminator (0x0)\n", .{});
    std.debug.print("----------------------------------------------------------\n", .{});

    std.debug.print("\n[*] Verification complete.\n", .{});
}

fn printSpoofData(data: *const stack_spoof.SpoofData) void {
    std.debug.print("SpoofData Layout:\n", .{});
    std.debug.print("  Fixup Label:   0x{X}\n", .{data.fixup});
    std.debug.print("  Original Ret:  0x{X}\n", .{data.original_return_addr});
    std.debug.print("  Frame 0 (RUTS): Ret=0x{X}, Size=0x{X}\n", .{data.frame_0_ret, data.frame_0_size});
    std.debug.print("  Frame 1 (BTIT): Ret=0x{X}, Size=0x{X}\n", .{data.frame_1_ret, data.frame_1_size});
    std.debug.print("  Proxy Gadget:  Ret=0x{X}, Size=0x{X}\n", .{data.gadget_ret, data.gadget_size});
}

fn resolveSymbol(addr: usize) ![]const u8 {
    // This is a simplified resolver for testing purposes.
    // It identifies which module the address belongs to.
    const k32 = @intFromPtr(resolver.resolveModule(hashes.H_KERNEL32) orelse return "unknown");
    const ntdll = @intFromPtr(resolver.resolveModule(hashes.H_NTDLL) orelse return "unknown");

    if (addr >= ntdll and addr < ntdll + 0x200000) {
        return try std.fmt.allocPrint(std.heap.page_allocator, "ntdll.dll+0x{X}", .{addr - ntdll});
    } else if (addr >= k32 and addr < k32 + 0x200000) {
        return try std.fmt.allocPrint(std.heap.page_allocator, "kernel32.dll+0x{X}", .{addr - k32});
    }
    return try std.fmt.allocPrint(std.heap.page_allocator, "0x{X}", .{addr});
}
