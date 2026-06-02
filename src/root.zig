pub const common = @import("common.zig");

pub const definitions = @import("definitions/definitions.zig");

pub const api = struct {
    pub const resolver = @import("resolver.zig");
};

pub const core = struct {
    pub const syscalls = @import("core/syscalls.zig");
    pub const injector = @import("core/injector.zig");
    pub const tasking = @import("core/tasking.zig");
    pub const coff_loader = @import("core/coff_loader.zig");
    pub const processes = @import("core/processes.zig");
    pub const spy = @import("core/spy.zig");
};

pub const evasion = struct {
    pub const environmental = @import("evasion/environmental.zig");
    pub const behavior = @import("evasion/behavior.zig");
    pub const iat = @import("evasion/iat.zig");
    pub const stack_spoof = @import("evasion/stack_spoof.zig");
    // pub const anti_debug = @import("evasion/anti_debug.zig");
    // pub const sleeper = @import("evasion/sleeper.zig");
};

pub const network = struct {
    pub const client = @import("network/client.zig");
    pub const havoc = @import("network/havoc.zig");
    pub const exfil = @import("network/exfil.zig");
    // pub const protocol = @import("network/protocol.zig");
    // pub const ddr = @import("network/ddr.zig");
};

pub const storage = struct {
    pub const crypto = @import("storage/crypto.zig");
    pub const stegano = @import("storage/stegano.zig");
    // pub const cache = @import("storage/cache.zig");
};

test {
    _ = @import("storage/chacha20_test.zig");
    _ = @import("network/exfil.zig");
}

