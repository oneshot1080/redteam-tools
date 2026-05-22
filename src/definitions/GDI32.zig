// GDI32.zig - Gdi32.dll API definitions
// Contains graphics, bitmap, and device context APIs

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// ===================================================================
// GDI Handle Types (these are defined in common.zig but re-exported here)
// ===================================================================
pub const HDC = common.HDC;
pub const HBITMAP = common.HBITMAP;
pub const HGDIOBJ = common.HGDIOBJ;

// ===================================================================
// Bitmap Structures
// ===================================================================
pub const BITMAPFILEHEADER = extern struct {
    bfType: u16 align(1),
    bfSize: u32 align(1),
    bfReserved1: u16 align(1),
    bfReserved2: u16 align(1),
    bfOffBits: u32 align(1),
};

pub const BITMAPINFOHEADER = extern struct {
    biSize: u32,
    biWidth: i32,
    biHeight: i32,
    biPlanes: u16,
    biBitCount: u16,
    biCompression: u32,
    biSizeImage: u32,
    biXPelsPerMeter: i32,
    biYPelsPerMeter: i32,
    biClrUsed: u32,
    biClrImportant: u32,
};

pub const RGBQUAD = extern struct {
    rgbBlue: u8,
    rgbGreen: u8,
    rgbRed: u8,
    rgbReserved: u8,
};

pub const BITMAPINFO = extern struct {
    bmiHeader: BITMAPINFOHEADER,
    bmiColors: [1]RGBQUAD,
};

// ===================================================================
// GDI Function Types
// ===================================================================
pub const GET_STOCK = *const fn (i32) callconv(WINAPI) ?common.HANDLE;
pub const GET_DC = *const fn (?common.HWND) callconv(WINAPI) ?HDC;
pub const RELEASE_DC = *const fn (?common.HWND, HDC) callconv(WINAPI) i32;
pub const CREATE_COMPATIBLE_DC = *const fn (?HDC) callconv(WINAPI) ?HDC;
pub const CREATE_COMPATIBLE_BITMAP = *const fn (HDC, i32, i32) callconv(WINAPI) ?HBITMAP;
pub const SELECT_OBJECT = *const fn (HDC, HGDIOBJ) callconv(WINAPI) ?HGDIOBJ;
pub const BIT_BLT = *const fn (HDC, i32, i32, i32, i32, HDC, i32, i32, u32) callconv(WINAPI) i32;
pub const DELETE_DC = *const fn (HDC) callconv(WINAPI) i32;
pub const DELETE_OBJECT = *const fn (HGDIOBJ) callconv(WINAPI) i32;
pub const GET_DIBITS = *const fn (HDC, HBITMAP, u32, u32, ?*anyopaque, *BITMAPINFO, u32) callconv(WINAPI) i32;
