// ADVAPI32.zig - Advapi32.dll API definitions
// Contains registry, service, and security APIs

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// Registry function types are already defined in KERNEL32.zig
// This file can be extended with additional Advapi32 APIs as needed