const spy_entry = @import("core/spy_entry.zig");

// Export the symbol so it's visible in the object file
export fn shellcodeMain() callconv(.c) void {
    spy_entry.shellcodeMain();
}
