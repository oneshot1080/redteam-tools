//! Build-time configuration.
//!
//! Host-specific values never live in the source tree: pass them on the command
//! line (`zig build -Dc2-host=10.10.14.7`) and the default only keeps the
//! project buildable out of the box. Identity values are deliberately boring
//! constants, filled from the host at runtime in a real deployment.
const std = @import("std");
const options = @import("build_options");

/// C2 host the agent checks in to, in both UTF-8 and the UTF-16 the WinHTTP
/// calls expect.
pub const c2_host = options.c2_host;
pub const c2_host_wide = std.unicode.utf8ToUtf16LeStringLiteral(options.c2_host);

/// Identity reported to the teamserver during registration.
pub const reported_username = "ADMIN";
pub const reported_internal_ip = "192.168.1.50";
