// ADVAPI32.zig - Advapi32.dll API definitions
// Contains registry, service, and security APIs

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// ===================================================================
// Registry Function Types
// ===================================================================
pub const REG_OPEN = *const fn (common.HANDLE, [*:0]const u16, u32, u32, *common.HANDLE) callconv(WINAPI) i32;
pub const REG_CLOSE = *const fn (common.HANDLE) callconv(WINAPI) i32;

// This file can be extended with additional Advapi32 APIs as needed
