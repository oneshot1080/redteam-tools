const std = @import("std");
const spy = @import("spy.zig");

// Provide a dummy root or needed constants if necessary
// But since spy.zig imports relative paths, we need to make sure those files exist 
// and the compiler can find them.

// Shellcode entry point
// Must use .c calling convention to ensure predictable stack layout
pub fn shellcodeMain() callconv(.c) void {
    spy.runSurveillance() catch {};
}
