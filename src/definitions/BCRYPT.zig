// BCRYPT.zig - BCrypt.dll API definitions
// Contains cryptographic primitives and related constants

const std = @import("std");
const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// ===================================================================
// BCrypt Constants
// ===================================================================
pub const BCRYPT_OBJECT_LENGTH = std.unicode.utf8ToUtf16LeStringLiteral("ObjectLength");
pub const BCRYPT_BLOCK_LENGTH = std.unicode.utf8ToUtf16LeStringLiteral("BlockLength");
pub const BCRYPT_CHAINING_MODE = std.unicode.utf8ToUtf16LeStringLiteral("ChainingMode");
pub const BCRYPT_CHAIN_MODE_CBC = std.unicode.utf8ToUtf16LeStringLiteral("ChainingModeCBC");
pub const BCRYPT_AES_ALGORITHM = std.unicode.utf8ToUtf16LeStringLiteral("AES");

// ===================================================================
// BCrypt Function Types
// ===================================================================
pub const BCRYPT_OPEN_ALG = *const fn (?*?*anyopaque, [*:0]const u16, ?[*:0]const u16, u32) callconv(WINAPI) i32;
pub const BCRYPT_SET_PROP = *const fn (?*anyopaque, [*:0]const u16, [*]const u8, u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_GET_PROP = *const fn (?*anyopaque, [*:0]const u16, [*]u8, u32, *u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_GEN_KEY = *const fn (?*anyopaque, ?*?*anyopaque, ?[*]u8, u32, [*]const u8, u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_ENCRYPT = *const fn (?*anyopaque, [*]const u8, u32, ?*anyopaque, ?[*]u8, u32, ?[*]u8, u32, *u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_DECRYPT = *const fn (?*anyopaque, [*]const u8, u32, ?*anyopaque, ?[*]u8, u32, ?[*]u8, u32, *u32, u32) callconv(WINAPI) i32;
pub const BCRYPT_CLOSE_ALG = *const fn (?*anyopaque, u32) callconv(WINAPI) i32;
pub const BCRYPT_DESTROY_KEY = *const fn (?*anyopaque) callconv(WINAPI) i32;
