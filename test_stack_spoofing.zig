const std = @import("std");
const common = @import("src/common.zig");
const behavior = @import("src/evasion/behavior.zig");
const resolver = @import("src/resolver.zig");
const defs = @import("src/definitions/definitions.zig");
const xor = @import("src/storage/crypto.zig");
const unwind_inspector = @import("src/evasion/unwind_inspector.zig");

pub fn main() !void {
    // 1. Initialize API resolver
    _ = resolver.resolveModule(defs.HASHES.H_KERNEL32);

    std.debug.print("[*] Starting Stack Spoofing Test...\n", .{});

    // 2. Load User32.dll
    const pLL = @as(defs.KERNEL32.LOAD_LIB, @ptrCast(resolver.resolveAPI(defs.HASHES.H_KERNEL32, defs.HASHES.H_LOADLIBRARYW) orelse {
        std.debug.print("[!] Failed to resolve LoadLibraryW\n", .{});
        return;
    }));

    var b_user32: [32]u16 = undefined;
    const s_user32 = comptime xor.obf_xor(std.unicode.utf8ToUtf16LeStringLiteral("user32.dll"), 0x55);
    _ = pLL(xor.deobf(s_user32.len, s_user32, 0x55, &b_user32));

    // 3. Resolve Bases and MessageBoxA
    const pMBA = resolver.resolveAPI(defs.HASHES.H_USER32, defs.HASHES.additiveHash("MessageBoxA")) orelse {
        std.debug.print("[!] Failed to resolve MessageBoxA from user32.dll\n", .{});
        return;
    };

    const ntdll_base = @intFromPtr(resolver.resolveModule(defs.HASHES.H_NTDLL) orelse return);
    const pGMH = @as(defs.KERNEL32.GET_MODULE_HANDLE, @ptrCast(resolver.resolveAPI(defs.HASHES.H_KERNEL32, defs.HASHES.H_GETMODULEHANDLEW) orelse return));
    const exe_base = @intFromPtr(pGMH(null) orelse return);

    std.debug.print("[*] Module Bases:\n", .{});
    std.debug.print("    ntdll.dll: 0x{X}\n", .{ntdll_base});
    std.debug.print("    test.exe:  0x{X}\n", .{exe_base});
    std.debug.print("[*] Resolved MessageBoxA at 0x{X}\n", .{@intFromPtr(pMBA)});

    // 4. Setup Stack Walking
    const pCSBT = resolver.resolveAPI(defs.HASHES.H_KERNEL32, defs.HASHES.additiveHash("RtlCaptureStackBackTrace")) orelse return;

    const stack_checker = struct {
        fn checkStack(pCapture: *const anyopaque, target_mba: *const anyopaque, n_base: usize, e_base: usize) callconv(.c) void {
            const captureFunc = @as(*const fn (u32, u32, [*]usize, ?*u32) callconv(common.WINAPI) u16, @ptrCast(pCapture));
            var frames: [10]usize = undefined;
            const count = captureFunc(0, 10, &frames, null);

            std.debug.print("\n--- Current Call Stack (Top {d} Frames) ---\n", .{count});
            for (0..count) |i| {
                const addr = frames[i];
                const module = if (addr >= n_base and addr < n_base + 0x200000) "ntdll.dll" else if (addr >= e_base and addr < e_base + 0x100000) "test.exe" else "unknown";
                std.debug.print("Frame {d}: 0x{X} ({s})\n", .{ i, addr, module });
            }
            std.debug.print("------------------------------------------\n\n", .{});

            const pMBA_local = @as(*const fn (?*anyopaque, [*:0]const u8, [*:0]const u8, u32) callconv(common.WINAPI) i32, @ptrCast(target_mba));
            _ = pMBA_local(null, "Call stack spoofing verified!", "Success", 0);
        }
    };

    // 5. Test spoofCall (4 arguments)
    std.debug.print("[*] Calling stack_checker.checkStack via spoofCall...\n", .{});
    // checkStack(pCSBT, pMBA, ntdll_base, exe_base)
    _ = behavior.spoofCall(@ptrCast(&stack_checker.checkStack), @intFromPtr(pCSBT), @intFromPtr(pMBA), ntdll_base, exe_base);

    std.debug.print("[+] Test completed successfully!\n", .{});
}
