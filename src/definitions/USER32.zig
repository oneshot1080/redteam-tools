// USER32.zig - User32.dll API definitions
// Contains windowing, input, and message handling APIs

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// ===================================================================
// Windowing Structures
// ===================================================================
pub const WNDCLASSW = extern struct {
    style: u32,
    lpfnWndProc: *const anyopaque,
    cbClsExtra: i32,
    cbWndExtra: i32,
    hInstance: ?common.windows.HANDLE,
    hIcon: ?common.windows.HANDLE,
    hCursor: ?common.windows.HANDLE,
    hbrBackground: ?common.windows.HANDLE,
    lpszMenuName: ?[*:0]const u16,
    lpszClassName: [*:0]const u16,
};

pub const POINT = extern struct { x: i32, y: i32 };

pub const MSG = extern struct {
    hwnd: ?common.windows.HWND,
    message: u32,
    wParam: usize,
    lParam: isize,
    time: u32,
    pt: POINT,
};

// ===================================================================
// Windowing Function Types
// ===================================================================
pub const REG_CLASS = *const fn (*WNDCLASSW) callconv(WINAPI) i16;
pub const CREATE_WINDOW = *const fn (u32, [*:0]const u16, [*:0]const u16, u32, i32, i32, i32, i32, ?common.windows.HWND, ?common.windows.HMENU, ?common.windows.HINSTANCE, ?*anyopaque) callconv(WINAPI) ?common.windows.HWND;
pub const SET_TIMER = *const fn (?common.windows.HWND, usize, usize, ?*anyopaque) callconv(WINAPI) usize;
pub const GET_MSG = *const fn (*MSG, ?common.windows.HWND, u32, u32) callconv(WINAPI) i32;
pub const TRANS_MSG = *const fn (*MSG) callconv(WINAPI) i32;
pub const DISP_MSG = *const fn (*MSG) callconv(WINAPI) isize;
pub const DEF_WIN_PROC = *const fn (?common.windows.HWND, u32, usize, isize) callconv(WINAPI) isize;
pub const POST_QUIT = *const fn (i32) callconv(WINAPI) void;
pub const DESTROY_WINDOW = *const fn (?common.windows.HWND) callconv(WINAPI) i32;