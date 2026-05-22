// WINHTTP.zig - Winhttp.dll API definitions
// Contains HTTP client APIs for C2 communication

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// ===================================================================
// WinHTTP Handle Types
// ===================================================================
pub const HINTERNET = *anyopaque;

// ===================================================================
// WinHTTP Constants
// ===================================================================
pub const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY = 0;
pub const WINHTTP_FLAG_SECURE = 0x00800000;
pub const WINHTTP_OPTION_SECURITY_FLAGS = 31;

pub const SECURITY_FLAG_IGNORE_UNKNOWN_CA = 0x00000100;
pub const SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE = 0x00000200;
pub const SECURITY_FLAG_IGNORE_CERT_CN_INVALID = 0x00001000;
pub const SECURITY_FLAG_IGNORE_CERT_DATE_INVALID = 0x00002000;
pub const SECURITY_FLAG_IGNORE_ALL_CERT_ERRORS = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;

// ===================================================================
// WinHTTP Function Pointer Types
// ===================================================================
pub const WIN_HTTP_OPEN = *const fn (?[*:0]const u16, u32, ?[*:0]const u16, ?[*:0]const u16, u32) callconv(WINAPI) ?HINTERNET;
pub const WIN_HTTP_CONNECT = *const fn (HINTERNET, ?[*:0]const u16, u16, u32) callconv(WINAPI) ?HINTERNET;
pub const WIN_HTTP_OPEN_REQUEST = *const fn (HINTERNET, ?[*:0]const u16, ?[*:0]const u16, ?[*:0]const u16, ?[*:0]const u16, ?*anyopaque, u32) callconv(WINAPI) ?HINTERNET;
pub const WIN_HTTP_SEND_REQUEST = *const fn (HINTERNET, ?[*:0]const u16, u32, ?*const anyopaque, u32, u32, usize) callconv(WINAPI) i32;
pub const WIN_HTTP_RECEIVE_RESPONSE = *const fn (HINTERNET, ?*anyopaque) callconv(WINAPI) i32;
pub const WIN_HTTP_QUERY_DATA_AVAILABLE = *const fn (HINTERNET, ?*u32) callconv(WINAPI) i32;
pub const WIN_HTTP_READ_DATA = *const fn (HINTERNET, ?*anyopaque, u32, ?*u32) callconv(WINAPI) i32;
pub const WIN_HTTP_CLOSE_HANDLE = *const fn (HINTERNET) callconv(WINAPI) i32;
pub const WIN_HTTP_SET_OPTION = *const fn (HINTERNET, u32, ?*const anyopaque, u32) callconv(WINAPI) i32;
