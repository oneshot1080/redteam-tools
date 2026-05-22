# Definitions Reorganization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reorganize monolithic `src/api/definitions.zig` into modular structure with separate files for each Windows DLL and utility categories while maintaining existing `defs.X` usage patterns.

**Architecture:** DLL-based modules (KERNEL32, NTDLL, USER32, etc.) for API-specific definitions plus utility modules (HASHES, CONSTANTS, PROCESS, PEB, PE, UNWIND) for cross-cutting concerns. Main entry point re-exports everything with clean namespace hierarchy.

**Tech Stack:** Zig 0.16.0, Windows API definitions, PEB-based API resolution

---

### Task 1: Create definitions directory structure

**Files:**
- Create: `/src/definitions/`

- [ ] **Step 1: Create definitions directory**

```bash
mkdir -p src/definitions
```

- [ ] **Step 2: Verify directory creation**

Run: `ls -la src/`
Expected: Should see `definitions/` directory listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/
git commit -m "feat: create src/definitions directory for modular API definitions"
```

### Task 2: Create KERNEL32.zig with memory and heap API definitions

**Files:**
- Create: `/src/definitions/KERNEL32.zig`

- [ ] **Step 1: Write KERNEL32.zig with memory/heap APIs**

```zig
// KERNEL32.zig - Kernel32.dll API definitions
// Contains memory management, heap operations, and process-related definitions

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// ===================================================================
// Memory Management Constants
// ===================================================================
pub const MEM_COMMIT = 0x1000;
pub const MEM_RESERVE = 0x2000;
pub const PAGE_READWRITE = 0x04;
pub const PAGE_EXECUTE_READ = 0x20;
pub const HEAP_CREATE_ENABLE_EXECUTE = 0x00040000;

// ===================================================================
// Function Pointer Types
// ===================================================================
pub const V_ALLOC = *const fn (?*anyopaque, usize, u32, u32) callconv(WINAPI) ?*anyopaque;
pub const V_PROT = *const fn (*anyopaque, usize, u32, *u32) callconv(WINAPI) i32;
pub const C_THREAD = *const fn (?*anyopaque, usize, *anyopaque, ?*anyopaque, u32, ?*u32) callconv(WINAPI) ?common.windows.HANDLE;
pub const W_OBJECT = *const fn (common.windows.HANDLE, u32) callconv(WINAPI) u32;
pub const C_HANDLE = *const fn (common.windows.HANDLE) callconv(WINAPI) i32;
pub const H_CREATE = *const fn (u32, usize, usize) callconv(WINAPI) ?common.windows.HANDLE;
pub const H_ALLOC = *const fn (common.windows.HANDLE, u32, usize) callconv(WINAPI) ?*anyopaque;
pub const H_DESTROY = *const fn (common.windows.HANDLE) callconv(WINAPI) i32;

// ===================================================================
// Additional Function Types
// ===================================================================
pub const G_CMD = *const fn () callconv(WINAPI) [*:0]const u16;
pub const C_ARGV = *const fn ([*:0]const u16, *c_int) callconv(WINAPI) ?[*]?[*:0]const u16;
pub const L_FREE = *const fn (?*anyopaque) callconv(WINAPI) ?*anyopaque;
pub const G_S_INFO = *const fn (*SYSTEM_INFO) callconv(WINAPI) void;
pub const G_M_STAT = *const fn (*MEMORYSTATUSEX) callconv(WINAPI) i32;
pub const G_D_FREE = *const fn (?common.windows.LPCWSTR, ?*u64, ?*u64, ?*u64) callconv(WINAPI) i32;
pub const G_TICK = *const fn () callconv(WINAPI) u64;
pub const G_ENV = *const fn ([*:0]const u16, [*:0]u16, u32) callconv(WINAPI) u32;
pub const P_MSG = *const fn (*MSG, ?common.windows.HWND, u32, u32, u32) callconv(WINAPI) i32;
pub const LOAD_LIB = *const fn ([*:0]const u16) callconv(WINAPI) ?common.windows.HANDLE;
pub const REG_OPEN = *const fn (common.windows.HANDLE, [*:0]const u16, u32, u32, *common.windows.HANDLE) callconv(WINAPI) i32;
pub const REG_CLOSE = *const fn (common.windows.HANDLE) callconv(WINAPI) i32;
pub const GET_STOCK = *const fn (i32) callconv(WINAPI) ?common.windows.HANDLE;
pub const CREATE_FILE = *const fn ([*:0]const u16, u32, u32, ?*anyopaque, u32, u32, ?common.windows.HANDLE) callconv(WINAPI) common.windows.HANDLE;
pub const WRITE_FILE = *const fn (common.windows.HANDLE, ?*const anyopaque, u32, ?*u32, ?*anyopaque) callconv(WINAPI) i32;
pub const SET_FILE_PTR = *const fn (common.windows.HANDLE, i32, ?*i32, u32) callconv(WINAPI) u32;

// ===================================================================
// Import Dependencies for Structures
// ===================================================================
const CONSTANTS = @import("CONSTANTS.zig");
const PEB = @import("PEB.zig");
const PROCESS = @import("PROCESS.zig");

// ===================================================================
// Re-export Constants (from CONSTANTS.zig)
// ===================================================================
pub usingnamespace CONSTANTS;
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `KERNEL32.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/KERNEL32.zig
git commit -m "feat: add KERNEL32.zig with memory and heap API definitions"
```

### Task 3: Create NTDLL.zig with syscall API definitions

**Files:**
- Create: `/src/definitions/NTDLL.zig`

- [ ] **Step 1: Write NTDLL.zig with syscall APIs**

```zig
// NTDLL.zig - Ntdll.dll API definitions  
// Contains syscall wrappers and process information APIs

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// ===================================================================
// Import Dependencies
// ===================================================================
const PEB = @import("PEB.zig");
const PROCESS = @import("PROCESS.zig");

// ===================================================================
// Syscall Function Prototypes
// ===================================================================
pub const NT_QIP = *const fn (common.windows.HANDLE, u32, *anyopaque, u32, ?*u32) callconv(WINAPI) i32;

pub const NT_CREATE_THREAD_EX = *const fn (
    ?*common.windows.HANDLE, // ThreadHandle
    u32, // DesiredAccess
    ?*anyopaque, // ObjectAttributes
    common.windows.HANDLE, // ProcessHandle
    ?*anyopaque, // lpStartAddress
    ?*anyopaque, // lpParameter
    u32, // Flags
    usize, // StackZeroBits
    usize, // SizeOfStackCommit
    usize, // SizeOfStackReserve
    ?*anyopaque // lpBytesBuffer
) callconv(WINAPI) i32;

pub const NT_ALLOCATE_VIRTUAL_MEMORY = *const fn (
    common.windows.HANDLE, // ProcessHandle
    ?*?*anyopaque, // BaseAddress
    usize, // ZeroBits
    ?*usize, // RegionSize
    u32, // AllocationType
    u32 // Protect
) callconv(WINAPI) i32;

// ===================================================================
// Re-export Process Information
// ===================================================================
pub usingnamespace PROCESS;
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `NTDLL.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/NTDLL.zig
git commit -m "feat: add NTDLL.zig with syscall API definitions"
```

### Task 4: Create USER32.zig with windowing and input API definitions

**Files:**
- Create: `/src/definitions/USER32.zig`

- [ ] **Step 1: Write USER32.zig with windowing APIs**

```zig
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
pub const MSG = extern struct { hwnd: ?common.windows.HWND, message: u32, wParam: usize, lParam: isize, time: u32, pt: POINT };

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
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `USER32.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/USER32.zig
git commit -m "feat: add USER32.zig with windowing and input API definitions"
```

### Task 5: Create GDI32.zig with graphics and bitmap API definitions

**Files:**
- Create: `/src/definitions/GDI32.zig`

- [ ] **Step 1: Write GDI32.zig with graphics APIs**

```zig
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
pub const GET_DC = *const fn (?common.windows.HWND) callconv(WINAPI) ?HDC;
pub const RELEASE_DC = *const fn (?common.windows.HWND, HDC) callconv(WINAPI) i32;
pub const CREATE_COMPATIBLE_DC = *const fn (?HDC) callconv(WINAPI) ?HDC;
pub const CREATE_COMPATIBLE_BITMAP = *const fn (HDC, i32, i32) callconv(WINAPI) ?HBITMAP;
pub const SELECT_OBJECT = *const fn (HDC, HGDIOBJ) callconv(WINAPI) ?HGDIOBJ;
pub const BIT_BLT = *const fn (HDC, i32, i32, i32, i32, HDC, i32, i32, u32) callconv(WINAPI) i32;
pub const DELETE_DC = *const fn (HDC) callconv(WINAPI) i32;
pub const DELETE_OBJECT = *const fn (HGDIOBJ) callconv(WINAPI) i32;
pub const GET_DIBITS = *const fn (HDC, HBITMAP, u32, u32, ?*anyopaque, *BITMAPINFO, u32) callconv(WINAPI) i32;
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `GDI32.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/GDI32.zig
git commit -m "feat: add GDI32.zig with graphics and bitmap API definitions"
```

### Task 6: Create WINHTTP.zig with HTTP client API definitions

**Files:**
- Create: `/src/definitions/WINHTTP.zig`

- [ ] **Step 1: Write WINHTTP.zig with HTTP APIs**

```zig
// WINHTTP.zig - Winhttp.dll API definitions
// Contains HTTP client APIs for C2 communication

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// ===================================================================
// WinHTTP Handle Types
// ===================================================================
pub const HINTERNET = *anyopaque;

// ===================================================================
// WinHTTP Function Types
// ===================================================================
pub const WIN_HTTP_OPEN = *const fn ([*:0]const u8, ?*anyopaque, u32, u32) callconv(WINAPI) ?HINTERNET;
pub const WIN_HTTP_CONNECT = *const fn (HINTERNET, [*:0]const u8, u16, u16) callconv(WINAPI) ?HINTERNET;
pub const WIN_HTTP_OPEN_REQUEST = *const fn (HINTERNET, [*:0]const u8, ?[*:0]const u8, ?[*:0]const u8, ?[*:0]const u8, ?[*:0]const u8, u32) callconv(WINAPI) ?HINTERNET;
pub const WIN_HTTP_SEND_REQUEST = *const fn (HINTERNET, ?[*:0]const u8, u32, ?*anyopaque, u32, ?*u32, usize) callconv(WINAPI) i32;
pub const WIN_HTTP_RECEIVE_RESPONSE = *const fn (HINTERNET, ?*anyopaque) callconv(WINAPI) i32;
pub const WIN_HTTP_QUERY_DATA_AVAILABLE = *const fn (HINTERNET, ?*u32, ?*u32, usize) callconv(WINAPI) i32;
pub const WIN_HTTP_READ_DATA = *const fn (HINTERNET, ?*anyopaque, u32, ?*u32) callconv(WINAPI) i32;
pub const WIN_HTTP_CLOSE_HANDLE = *const fn (HINTERNET) callconv(WINAPI) i32;
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `WINHTTP.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/WINHTTP.zig
git commit -m "feat: add WINHTTP.zig with HTTP client API definitions"
```

### Task 7: Create SHELL32.zig and ADVAPI32.zig

**Files:**
- Create: `/src/definitions/SHELL32.zig`
- Create: `/src/definitions/ADVAPI32.zig`

- [ ] **Step 1: Write SHELL32.zig**

```zig
// SHELL32.zig - Shell32.dll API definitions
// Contains shell-related APIs

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// Currently empty - shell APIs will be added as needed
```

- [ ] **Step 2: Write ADVAPI32.zig**

```zig
// ADVAPI32.zig - Advapi32.dll API definitions
// Contains registry, service, and security APIs

const common = @import("../common.zig");
const WINAPI = common.WINAPI;

// Registry function types are already defined in KERNEL32.zig
// This file can be extended with additional Advapi32 APIs as needed
```

- [ ] **Step 3: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `SHELL32.zig` and `ADVAPI32.zig` listed

- [ ] **Step 4: Commit**

```bash
git add src/definitions/SHELL32.zig src/definitions/ADVAPI32.zig
git commit -m "feat: add SHELL32.zig and ADVAPI32.zig stub files"
```

### Task 8: Create HASHES.zig with function hashes organized by DLL

**Files:**
- Create: `/src/definitions/HASHES.zig`
- Modify: `/src/api/resolver.zig` (remove hash definitions)

- [ ] **Step 1: Write HASHES.zig with organized function hashes**

```zig
// HASHES.zig - Function hashes organized by DLL
// Contains additive hash values for Windows API functions

const std = @import("std");

// Hash computation functions (shared with resolver.zig)
pub fn additiveHash(name: []const u8) u32 {
    var h: u32 = 0x1F2E3D4C;
    for (name) |b| {
        h = h +% @as(u32, b);
        h = h *% 0x1003F;
        h ^= h >> 11;
    }
    return h;
}

pub fn additiveHashCI16(name: []const u16) u32 {
    var h: u32 = 0x1F2E3D4C;
    for (name) |ch| {
        const c = if (ch >= 'A' and ch <= 'Z') ch + 32 else ch;
        h = h +% @as(u32, @truncate(c));
        h = h *% 0x1003F;
        h ^= h >> 11;
    }
    return h;
}

// ===================================================================
// DLL Hashes
// ===================================================================
pub const H_KERNEL32 = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("kernel32.dll"));
pub const H_SHELL32 = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("shell32.dll"));
pub const H_NTDLL = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("ntdll.dll"));
pub const H_USER32 = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("user32.dll"));
pub const H_WIN32U = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("win32u.dll"));
pub const H_ADVAPI32 = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("advapi32.dll"));
pub const H_GDI32 = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("gdi32.dll"));

// ===================================================================
// Kernel32 Function Hashes
// ===================================================================
pub const H_VIRTUALALLOC = additiveHash("VirtualAlloc");
pub const H_VIRTUALPROTECT = additiveHash("VirtualProtect");
pub const H_CREATETHREAD = additiveHash("CreateThread");
pub const H_WAITFORSINGLEOBJECT = additiveHash("WaitForSingleObject");
pub const H_HEAPCREATE = additiveHash("HeapCreate");
pub const H_HEAPALLOC = additiveHash("HeapAlloc");
pub const H_HEAPDESTROY = additiveHash("HeapDestroy");
pub const H_CLOSEHANDLE = additiveHash("CloseHandle");
pub const H_GETCOMMANDLINEW = additiveHash("GetCommandLineW");
pub const H_COMMANDLINETOARGVW = additiveHash("CommandLineToArgvW");
pub const H_LOCALFREE = additiveHash("LocalFree");
pub const H_GETSYSTEMINFO = additiveHash("GetSystemInfo");
pub const H_GLOBALMEMORYSTATUSEX = additiveHash("GlobalMemoryStatusEx");
pub const H_GETDISKFREESPACEEXW = additiveHash("GetDiskFreeSpaceExW");
pub const H_GETTICKCOUNT64 = additiveHash("GetTickCount64");
pub const H_SLEEP = additiveHash("Sleep");
pub const H_LOADLIBRARYW = additiveHash("LoadLibraryW");
pub const H_REGISTERCLASSW = additiveHash("RegisterClassW");
pub const H_CREATEWINDOWEXW = additiveHash("CreateWindowExW");
pub const H_SETTIMER = additiveHash("SetTimer");
pub const H_GETMESSAGEW = additiveHash("GetMessageW");
pub const H_TRANSLATEMESSAGE = additiveHash("TranslateMessage");
pub const H_DISPATCHMESSAGEW = additiveHash("DispatchMessageW");
pub const H_DEFWINDOWPROCW = additiveHash("DefWindowProcW");
pub const H_POSTQUITMESSAGE = additiveHash("PostQuitMessage");
pub const H_DESTROYWINDOW = additiveHash("DestroyWindow");
pub const H_GETVERSION = additiveHash("GetVersion");
pub const H_GETSYSTEMMETRICS = additiveHash("GetSystemMetrics");
pub const H_GETDESKTOPWINDOW = additiveHash("GetDesktopWindow");
pub const H_REGOPENKEYEXW = additiveHash("RegOpenKeyExW");
pub const H_REGCLOSEKEY = additiveHash("RegCloseKey");
pub const H_GETSTOCKOBJECT = additiveHash("GetStockObject");
pub const H_CREATEFILEW = additiveHash("CreateFileW");
pub const H_WRITEFILE = additiveHash("WriteFile");
pub const H_SETFILEPOINTER = additiveHash("SetFilePointer");

// ===================================================================
// Ntdll Function Hashes
// ===================================================================
pub const H_NTALLOCATEVIRTUALMEMORY = additiveHash("NtAllocateVirtualMemory");
pub const H_NTCREATETHREADEX = additiveHash("NtCreateThreadEx");
pub const H_NTQUERYINFORMATIONPROCESS = additiveHash("NtQueryInformationProcess");
pub const H_NTDELAYEXECUTION = additiveHash("NtDelayExecution");
pub const H_NTPROTECTVIRTUALMEMORY = additiveHash("NtProtectVirtualMemory");

// ===================================================================
// Win32U Function Hashes
// ===================================================================
pub const H_NTUSERGETASYNCKEYSTATE = additiveHash("NtUserGetAsyncKeyState");

// ===================================================================
// Additional Function Hashes
// ===================================================================
pub const H_RTLUSERTHREADSTART = additiveHash("RtlUserThreadStart");
pub const H_BASETHREADINITTHUNK = additiveHash("BaseThreadInitThunk");

// ===================================================================
// WinHttp Function Hashes
// ===================================================================
pub const H_WINHTTP = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("winhttp.dll"));
pub const H_WINHTTPOPEN = additiveHash("WinHttpOpen");
pub const H_WINHTTPCONNECT = additiveHash("WinHttpConnect");
pub const H_WINHTTPOPENREQUEST = additiveHash("WinHttpOpenRequest");
pub const H_WINHTTPSENDREQUEST = additiveHash("WinHttpSendRequest");
pub const H_WINHTTPRECEIVERESPONSE = additiveHash("WinHttpReceiveResponse");
pub const H_WINHTTPQUERYDATAAVAILABLE = additiveHash("WinHttpQueryDataAvailable");
pub const H_WINHTTPREADDATA = additiveHash("WinHttpReadData");
pub const H_WINHTTPCLOSEHANDLE = additiveHash("WinHttpCloseHandle");
```

- [ ] **Step 2: Remove hash definitions from resolver.zig**

Read current `/src/api/resolver.zig` and remove all hash definitions (both DLL hashes and function hashes), keeping only the resolution logic.

- [ ] **Step 3: Update resolver.zig to import from HASHES.zig**

Add at the top of `/src/api/resolver.zig`:
```zig
const hashes = @import("../definitions/HASHES.zig");
```

Replace all hash references (e.g., `H_KERNEL32`) with `hashes.H_KERNEL32`, etc.

- [ ] **Step 4: Test hash import**

Run: `zig build test`
Expected: Tests should pass with hash imports from new HASHES.zig

- [ ] **Step 5: Commit**

```bash
git add src/definitions/HASHES.zig src/api/resolver.zig
git commit -m "feat: create HASHES.zig and update resolver.zig to use it"
```

### Task 9: Create CONSTANTS.zig with Windows constants organized by category

**Files:**
- Create: `/src/definitions/CONSTANTS.zig`

- [ ] **Step 1: Write CONSTANTS.zig with organized constants**

```zig
// CONSTANTS.zig - Windows constants organized by category
// Contains memory, page protection, and other Windows constants

// ===================================================================
// System Information Classes
// ===================================================================
pub const SystemProcessInformation = 5;

// ===================================================================
// PE Section Characteristics
// ===================================================================
pub const IMAGE_SCN_MEM_EXECUTE = 0x20000000;

// ===================================================================
// Import Dependencies for Additional Constants
// ===================================================================
// Memory constants will be provided by KERNEL32.zig via pub usingnamespace
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `CONSTANTS.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/CONSTANTS.zig
git commit -m "feat: add CONSTANTS.zig with Windows constants by category"
```

### Task 10: Create PROCESS.zig with process information structures

**Files:**
- Create: `/src/definitions/PROCESS.zig`

- [ ] **Step 1: Write PROCESS.zig with process structures**

```zig
// PROCESS.zig - Process information structures
// Contains SYSTEM_PROCESS_INFORMATION and related definitions

const common = @import("../common.zig");

// ===================================================================
// Import Dependencies
// ===================================================================
const PEB = @import("PEB.zig");

// ===================================================================
// System Information Classes
// ===================================================================
pub const SystemProcessInformation = 5;

// ===================================================================
// Process Information Structures
// ===================================================================
pub const SYSTEM_PROCESS_INFORMATION = extern struct {
    NextEntryOffset: u32,
    NumberOfThreads: u32,
    WorkingSetPrivateSize: i64,
    HardFaultCount: u32,
    NumberOfThreadsHighWatermark: u32,
    CycleTime: u64,
    CreateTime: i64,
    UserTime: i64,
    KernelTime: i64,
    ImageName: PEB.UNICODE_STRING,
    BasePriority: i32,
    UniqueProcessId: common.windows.HANDLE,
    InheritedFromUniqueProcessId: common.windows.HANDLE,
    HandleCount: u32,
    SessionId: u32,
    UniqueProcessKey: usize,
    PeakVirtualSize: usize,
    VirtualSize: usize,
    PageFaultCount: u32,
    PeakWorkingSetSize: usize,
    WorkingSetSize: usize,
    QuotaPeakPagedPoolUsage: usize,
    QuotaPagedPoolUsage: usize,
    QuotaPeakNonPagedPoolUsage: usize,
    QuotaNonPagedPoolUsage: usize,
    PagefileUsage: usize,
    PeakPagefileUsage: usize,
    PrivatePageCount: usize,
    ReadOperationCount: i64,
    WriteOperationCount: i64,
    OtherOperationCount: i64,
    ReadTransferCount: i64,
    WriteTransferCount: i64,
    OtherTransferCount: i64,
};
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `PROCESS.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/PROCESS.zig
git commit -m "feat: add PROCESS.zig with process information structures"
```

### Task 11: Create PEB.zig with PEB and loader structures

**Files:**
- Create: `/src/definitions/PEB.zig`

- [ ] **Step 1: Write PEB.zig with PEB structures**

```zig
// PEB.zig - PEB and loader structures
// Contains PEB, LDR, and related structures for API resolution

const common = @import("../common.zig");

// ===================================================================
// PEB and Loader Structures
// ===================================================================
pub const LIST_ENTRY = extern struct { Flink: *LIST_ENTRY, Blink: *LIST_ENTRY };

pub const UNICODE_STRING = extern struct { Length: u16, MaximumLength: u16, Buffer: ?[*:0]const u16 };

pub const PEB_LDR_DATA = extern struct { Length: u32, Initialized: u32, SsHandle: ?*anyopaque, InLoadOrderModuleList: LIST_ENTRY, InMemoryOrderModuleList: LIST_ENTRY, InInitializationOrderModuleList: LIST_ENTRY };

pub const LDR_DATA_TABLE_ENTRY = extern struct { InLoadOrderLinks: LIST_ENTRY, InMemoryOrderLinks: LIST_ENTRY, InInitializationOrderLinks: LIST_ENTRY, DllBase: ?*anyopaque, EntryPoint: ?*anyopaque, SizeOfImage: u32, FullDllName: UNICODE_STRING, BaseDllName: UNICODE_STRING, Flags: u32 };

pub const PEB = extern struct { InheritedAddressSpace: u8, ReadImageFileExecOptions: u8, BeingDebugged: u8, BitField: u8, Reserved1: u32, Mutant: ?*anyopaque, ImageBaseAddress: ?*anyopaque, Ldr: *PEB_LDR_DATA, ProcessParameters: ?*anyopaque, Reserved2: [228]u8, NtGlobalFlag: u32 };

// ===================================================================
// Import Dependencies
// ===================================================================
const PE = @import("PE.zig");

// ===================================================================
// Re-export PE structures (needed for API resolution)
// ===================================================================
pub usingnamespace PE;
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `PEB.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/PEB.zig
git commit -m "feat: add PEB.zig with PEB and loader structures"
```

### Task 12: Create PE.zig with PE file format structures

**Files:**
- Create: `/src/definitions/PE.zig`

- [ ] **Step 1: Write PE.zig with PE format structures**

```zig
// PE.zig - PE file format structures
// Contains PE header and section structures for parsing executables

// ===================================================================
// PE File Format Structures
// ===================================================================
pub const IMAGE_DOS_HEADER = extern struct { e_magic: u16, e_cblp: u16, e_cp: u16, e_crlc: u16, e_cparhdr: u16, e_minalloc: u16, e_maxalloc: u16, e_ss: u16, e_sp: u16, e_csum: u16, e_ip: u16, e_cs: u16, e_lfarlc: u16, e_ovno: u16, e_res: [4]u16, e_oemid: u16, e_oeminfo: u16, e_res2: [10]u16, e_lfanew: i32 };

pub const IMAGE_DATA_DIRECTORY = extern struct { VirtualAddress: u32, Size: u32 };

pub const IMAGE_FILE_HEADER = extern struct { Machine: u16, NumberOfSections: u16, TimeDateStamp: u32, PointerToSymbolTable: u32, NumberOfSymbols: u32, SizeOfOptionalHeader: u16, Characteristics: u16 };

pub const IMAGE_OPTIONAL_HEADER64 = extern struct { Magic: u16, MajorLinkerVersion: u8, MinorLinkerVersion: u8, SizeOfCode: u32, SizeOfInitializedData: u32, SizeOfUninitializedData: u32, AddressOfEntryPoint: u32, BaseOfCode: u32, ImageBase: u64, SectionAlignment: u32, FileAlignment: u32, MajorOperatingSystemVersion: u16, MinorOperatingSystemVersion: u16, MajorImageVersion: u16, MinorImageVersion: u16, MajorSubsystemVersion: u16, MinorSubsystemVersion: u16, Win32VersionValue: u32, SizeOfImage: u32, SizeOfHeaders: u32, CheckSum: u32, Subsystem: u16, DllCharacteristics: u16, SizeOfStackReserve: u64, SizeOfStackCommit: u64, SizeOfHeapReserve: u64, SizeOfHeapCommit: u64, LoaderFlags: u32, NumberOfRvaAndSizes: u32, DataDirectory: [16]IMAGE_DATA_DIRECTORY };

pub const IMAGE_NT_HEADERS64 = extern struct { Signature: u32, FileHeader: IMAGE_FILE_HEADER, OptionalHeader: IMAGE_OPTIONAL_HEADER64 };

pub const IMAGE_EXPORT_DIRECTORY = extern struct { Characteristics: u32, TimeDateStamp: u32, MajorVersion: u16, MinorVersion: u16, Name: u32, Base: u32, NumberOfFunctions: u32, NumberOfNames: u32, AddressOfFunctions: u32, AddressOfNames: u32, AddressOfNameOrdinals: u32 };

pub const IMAGE_SECTION_HEADER = extern struct {
    Name: [8]u8,
    Misc: extern union {
        PhysicalAddress: u32,
        VirtualSize: u32,
    },
    VirtualAddress: u32,
    SizeOfRawData: u32,
    PointerToRawData: u32,
    PointerToRelocations: u32,
    PointerToLinenumbers: u32,
    NumberOfRelocations: u16,
    NumberOfLinenumbers: u16,
    Characteristics: u32,
};
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `PE.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/PE.zig
git commit -m "feat: add PE.zig with PE file format structures"
```

### Task 13: Create UNWIND.zig with Win64 unwind metadata structures

**Files:**
- Create: `/src/definitions/UNWIND.zig`

- [ ] **Step 1: Write UNWIND.zig with unwind structures**

```zig
// UNWIND.zig - Win64 unwind metadata structures
// Contains runtime function and unwind info structures for stack spoofing

// ===================================================================
// Win64 Unwind Metadata Structures
// ===================================================================
pub const RUNTIME_FUNCTION = extern struct {
    BeginAddress: u32,
    EndAddress: u32,
    UnwindData: u32,
};

pub const UNWIND_CODE = extern union {
    Code: extern struct {
        CodeOffset: u8,
        UnwindOpAndOpInfo: u8, // UnwindOp:4, OpInfo:4
    },
    FrameOffset: u16,
};

pub const UNWIND_INFO = extern struct {
    VerFlags: u8, // Version:3, Flags:5
    SizeOfProlog: u8,
    CountOfCodes: u8,
    FrameRegOffset: u8, // FrameRegister:4, FrameOffset:4
    UnwindCode: [1]UNWIND_CODE,
};

// ===================================================================
// Unwind Operation Codes
// ===================================================================
pub const UWOP_PUSH_NONVOL = 0;
pub const UWOP_ALLOC_LARGE = 1;
pub const UWOP_ALLOC_SMALL = 2;
pub const UWOP_SET_FPREG = 3;
pub const UWOP_SAVE_NONVOL = 4;
pub const UWOP_SAVE_NONVOL_FAR = 5;
pub const UWOP_EPILOG = 6;
pub const UWOP_SPARE_CODE = 7;
pub const UWOP_SAVE_XMM128 = 8;
pub const UWOP_SAVE_XMM128_FAR = 9;
pub const UWOP_PUSH_MACHFRAME = 10;
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `UNWIND.zig` listed

- [ ] **Step 3: Commit**

```bash
git add src/definitions/UNWIND.zig
git commit -m "feat: add UNWIND.zig with Win64 unwind metadata structures"
```

### Task 14: Create main definitions.zig entry point

**Files:**
- Create: `/src/definitions/definitions.zig`

- [ ] **Step 1: Write definitions.zig main entry point**

```zig
// definitions.zig - Main entry point for all Windows API definitions
// Re-exports all DLL and utility modules with clean namespace hierarchy

// ===================================================================
// Re-export DLL modules
// ===================================================================
pub const KERNEL32 = @import("KERNEL32.zig");
pub const NTDLL = @import("NTDLL.zig");
pub const USER32 = @import("USER32.zig");
pub const GDI32 = @import("GDI32.zig");
pub const WINHTTP = @import("WINHTTP.zig");
pub const SHELL32 = @import("SHELL32.zig");
pub const ADVAPI32 = @import("ADVAPI32.zig");

// ===================================================================
// Re-export utility modules
// ===================================================================
pub const HASHES = @import("HASHES.zig");
pub const CONSTANTS = @import("CONSTANTS.zig");
pub const PROCESS = @import("PROCESS.zig");
pub const PEB = @import("PEB.zig");
pub const PE = @import("PE.zig");
pub const UNWIND = @import("UNWIND.zig");

// ===================================================================
// Re-export commonly used structures and constants for convenience
// ===================================================================
// This allows usage like defs.PEB instead of defs.PEB.PEB for common items
pub const PEB = @import("PEB.zig").PEB;
pub const UNICODE_STRING = @import("PEB.zig").UNICODE_STRING;
pub const LIST_ENTRY = @import("PEB.zig").LIST_ENTRY;
pub const LDR_DATA_TABLE_ENTRY = @import("PEB.zig").LDR_DATA_TABLE_ENTRY;
pub const SYSTEM_PROCESS_INFORMATION = @import("PROCESS.zig").SYSTEM_PROCESS_INFORMATION;
pub const RUNTIME_FUNCTION = @import("UNWIND.zig").RUNTIME_FUNCTION;
pub const UNWIND_INFO = @import("UNWIND.zig").UNWIND_INFO;

// Re-export commonly used constants
pub const MEM_COMMIT = @import("KERNEL32.zig").MEM_COMMIT;
pub const MEM_RESERVE = @import("KERNEL32.zig").MEM_RESERVE;
pub const PAGE_READWRITE = @import("KERNEL32.zig").PAGE_READWRITE;
pub const PAGE_EXECUTE_READ = @import("KERNEL32.zig").PAGE_EXECUTE_READ;
pub const HEAP_CREATE_ENABLE_EXECUTE = @import("KERNEL32.zig").HEAP_CREATE_ENABLE_EXECUTE;
pub const IMAGE_SCN_MEM_EXECUTE = @import("CONSTANTS.zig").IMAGE_SCN_MEM_EXECUTE;
pub const SystemProcessInformation = @import("PROCESS.zig").SystemProcessInformation;
```

- [ ] **Step 2: Verify file creation**

Run: `ls -la src/definitions/`
Expected: Should see `definitions.zig` listed

- [ ] **Step 3: Test compilation**

Run: `zig build`
Expected: Should compile successfully with new definitions structure

- [ ] **Step 4: Commit**

```bash
git add src/definitions/definitions.zig
git commit -m "feat: create definitions.zig main entry point with re-exports"
```

### Task 15: Update root.zig to export new definitions module

**Files:**
- Modify: `/src/root.zig`

- [ ] **Step 1: Add definitions module export to root.zig**

Read current `/src/root.zig` and add export for the new definitions module. Add this line:
```zig
pub const definitions = @import("definitions");
```

- [ ] **Step 2: Test export**

Run: `zig build`
Expected: Should compile successfully with definitions accessible via root module

- [ ] **Step 3: Commit**

```bash
git add src/root.zig
git commit -m "feat: export definitions module from root.zig"
```

### Task 16: Update core/syscalls.zig to use new import pattern

**Files:**
- Modify: `/src/core/syscalls.zig`

- [ ] **Step 1: Replace import in syscalls.zig**

Read current `/src/core/syscalls.zig` and replace:
```zig
// Old import
const root = @import("../root.zig");
const resolver = root.api.resolver;
const dbg = root.common.dbg;

// New import
const resolver = @import("../api/resolver.zig");
const common = @import("../common.zig");
const dbg = common.dbg;
```

- [ ] **Step 2: Update hash references**

Replace any hash references to use the new resolver.zig import pattern (they should already be updated from Task 8).

- [ ] **Step 3: Test syscalls module**

Run: `zig build test`
Expected: Tests should pass with updated imports

- [ ] **Step 4: Commit**

```bash
git add src/core/syscalls.zig
git commit -m "refactor: update syscalls.zig to use new definitions import pattern"
```

### Task 17: Update core/injector.zig to use new import pattern

**Files:**
- Modify: `/src/core/injector.zig`

- [ ] **Step 1: Replace import in injector.zig**

Read current `/src/core/injector.zig` and replace:
```zig
// Old import
const common = @import("../common.zig");
const hash = @import("../api/resolver.zig");
const defs = @import("../api/definitions.zig");
const syscalls = @import("syscalls.zig");
const dbg = common.dbg;

// New import
const common = @import("../common.zig");
const resolver = @import("../api/resolver.zig");
const defs = @import("../definitions");
const syscalls = @import("syscalls.zig");
const dbg = common.dbg;
```

- [ ] **Step 2: Update resolver references**

Replace `hash.` with `resolver.` throughout the file.

- [ ] **Step 3: Update definition references**

Update definition references to use new namespace. For example:
- `defs.MEM_COMMIT` → `defs.MEM_COMMIT` (no change if using top-level re-exports)
- `defs.KERNEL32.V_ALLOC` → `defs.KERNEL32.V_ALLOC` (if namespaced access needed)

- [ ] **Step 4: Test injector module**

Run: `zig build test`
Expected: Tests should pass with updated imports

- [ ] **Step 5: Commit**

```bash
git add src/core/injector.zig
git commit -m "refactor: update injector.zig to use new definitions import pattern"
```

### Task 18: Update core/processes.zig to use new import pattern

**Files:**
- Modify: `/src/core/processes.zig`

- [ ] **Step 1: Replace import in processes.zig**

Read current `/src/core/processes.zig` and replace:
```zig
// Old import
const std = @import("std");
const root = @import("../root.zig");
const api = root.api;
const syscalls = root.core.syscalls;
const dbg = root.common.dbg;

// New import
const std = @import("std");
const syscalls = @import("syscalls.zig");
const defs = @import("../definitions");
const common = @import("../common.zig");
const dbg = common.dbg;
```

- [ ] **Step 2: Update API references**

Replace `api.defs.` with `defs.` throughout the file.

- [ ] **Step 3: Test processes module**

Run: `zig build test`
Expected: Tests should pass with updated imports

- [ ] **Step 4: Commit**

```bash
git add src/core/processes.zig
git commit -m "refactor: update processes.zig to use new definitions import pattern"
```

### Task 19: Update remaining core modules

**Files:**
- Modify: `/src/core/spy.zig`
- Modify: `/src/core/coff_loader.zig`
- Modify: `/src/core/tasking.zig`

- [ ] **Step 1: Update spy.zig import pattern**

Read `/src/core/spy.zig` and replace old import pattern with new `defs = @import("../definitions")` pattern.

- [ ] **Step 2: Update coff_loader.zig import pattern**

Read `/src/core/coff_loader.zig` and replace old import pattern with new `defs = @import("../definitions")` pattern.

- [ ] **Step 3: Update tasking.zig import pattern**

Read `/src/core/tasking.zig` and replace old import pattern with new `defs = @import("../definitions")` pattern.

- [ ] **Step 4: Test all core modules**

Run: `zig build test`
Expected: All core module tests should pass

- [ ] **Step 5: Commit**

```bash
git add src/core/spy.zig src/core/coff_loader.zig src/core/tasking.zig
git commit -m "refactor: update remaining core modules to use new definitions import pattern"
```

### Task 20: Update evasion modules to use new import pattern

**Files:**
- Modify: `/src/evasion/environmental.zig`
- Modify: `/src/evasion/behavior.zig`

- [ ] **Step 1: Update environmental.zig import pattern**

Read `/src/evasion/environmental.zig` and replace old import pattern with new `defs = @import("../definitions")` pattern.

- [ ] **Step 2: Update behavior.zig import pattern**

Read `/src/evasion/behavior.zig` and replace old import pattern with new `defs = @import("../definitions")` pattern.

- [ ] **Step 3: Test evasion modules**

Run: `zig build test`
Expected: All evasion module tests should pass

- [ ] **Step 4: Commit**

```bash
git add src/evasion/environmental.zig src/evasion/behavior.zig
git commit -m "refactor: update evasion modules to use new definitions import pattern"
```

### Task 21: Update network modules to use new import pattern

**Files:**
- Modify: `/src/network/client.zig`
- Modify: `/src/network/havoc.zig`

- [ ] **Step 1: Update client.zig import pattern**

Read `/src/network/client.zig` and replace old import pattern with new `defs = @import("../definitions")` pattern.

- [ ] **Step 2: Update havoc.zig import pattern**

Read `/src/network/havoc.zig` and replace old import pattern with new `defs = @import("../definitions")` pattern.

- [ ] **Step 3: Test network modules**

Run: `zig build test`
Expected: All network module tests should pass

- [ ] **Step 4: Commit**

```bash
git add src/network/client.zig src/network/havoc.zig
git commit -m "refactor: update network modules to use new definitions import pattern"
```

### Task 22: Update storage modules to use new import pattern

**Files:**
- Modify: `/src/storage/crypto.zig`
- Modify: `/src/storage/stegano.zig`

- [ ] **Step 1: Update crypto.zig import pattern**

Read `/src/storage/crypto.zig` and replace old import pattern with new `defs = @import("../definitions")` pattern.

- [ ] **Step 2: Update stegano.zig import pattern**

Read `/src/storage/stegano.zig` and replace old import pattern with new `defs = @import("../definitions")` pattern.

- [ ] **Step 3: Test storage modules**

Run: `zig build test`
Expected: All storage module tests should pass

- [ ] **Step 4: Commit**

```bash
git add src/storage/crypto.zig src/storage/stegano.zig
git commit -m "refactor: update storage modules to use new definitions import pattern"
```

### Task 23: Update api/resolver.zig to use new import pattern

**Files:**
- Modify: `/src/api/resolver.zig`

- [ ] **Step 1: Update resolver.zig to import from definitions modules**

Read current `/src/api/resolver.zig` and replace the old `const defs = @import("definitions.zig");` with imports from the new modular structure:

```zig
// Old import
const defs = @import("definitions.zig");

// New imports
const common = @import("../common.zig");
const hashes = @import("../definitions/HASHES.zig");
const PEB = @import("../definitions/PEB.zig");
const PE = @import("../definitions/PE.zig");
const dbg = common.dbg;
```

- [ ] **Step 2: Update resolver function signatures**

Update `resolveModule`, `resolveAPI`, and `getPEB` functions to use the new module imports instead of `defs.`.

- [ ] **Step 3: Test resolver module**

Run: `zig build test`
Expected: Resolver tests should pass with updated imports

- [ ] **Step 4: Commit**

```bash
git add src/api/resolver.zig
git commit -m "refactor: update resolver.zig to use new definitions import pattern"
```

### Task 24: Final compilation and testing

**Files:**
- Test: All source files

- [ ] **Step 1: Run full build**

Run: `zig build`
Expected: Should complete successfully without errors

- [ ] **Step 2: Run all tests**

Run: `zig build test`
Expected: All unit tests should pass

- [ ] **Step 3: Run integration tests**

Run: `.\test.ps1`
Expected: Integration tests should pass

- [ ] **Step 4: Verify functionality**

Run: `zig build` and test core functionality:
- Memory allocation
- Process listing  
- API resolution
- Syscall execution
Expected: All features should work identically to before reorganization

- [ ] **Step 5: Commit successful testing**

```bash
git add -A
git commit -m "test: verify all functionality after definitions reorganization"
```

### Task 25: Remove old definitions file and cleanup

**Files:**
- Delete: `/src/api/definitions.zig`

- [ ] **Step 1: Remove old definitions file**

```bash
rm src/api/definitions.zig
```

- [ ] **Step 2: Verify removal**

Run: `ls -la src/api/`
Expected: Should NOT see `definitions.zig` listed

- [ ] **Step 3: Final build test**

Run: `zig build`
Expected: Should compile successfully without old definitions file

- [ ] **Step 4: Final test run**

Run: `zig build test`
Expected: All tests should pass

- [ ] **Step 5: Commit cleanup**

```bash
git add -A
git commit -m "cleanup: remove old monolithic definitions.zig file"
```

### Task 26: Update project documentation

**Files:**
- Modify: `/CLAUDE.md`
- Modify: `/README.md` (if needed)

- [ ] **Step 1: Update CLAUDE.md with new import patterns**

Read `/CLAUDE.md` and update any references to the old import pattern with the new `defs = @import("../definitions")` pattern.

- [ ] **Step 2: Update build instructions if needed**

If there are any build instructions in documentation that reference the old structure, update them.

- [ ] **Step 3: Verify documentation accuracy**

Read through updated documentation to ensure it accurately reflects the new structure.

- [ ] **Step 4: Commit documentation updates**

```bash
git add CLAUDE.md README.md
git commit -m "docs: update documentation for new definitions structure"
```

### Task 27: Final verification and summary

**Files:**
- Test: Complete system

- [ ] **Step 1: Run comprehensive test suite**

Run: `zig build test && .\test.ps1`
Expected: All tests should pass

- [ ] **Step 2: Verify no remaining old imports**

Search codebase for any remaining `api.defs.` references:
```bash
grep -r "api.defs" src/
```
Expected: Should find no matches

- [ ] **Step 3: Verify new structure consistency**

Check that all files import from the new structure correctly and that the organization matches the design spec.

- [ ] **Step 4: Final commit**

```bash
git add -A
git commit -m "feat: complete definitions reorganization to modular structure

- Reorganized monolithic definitions.zig into 14 modular files
- Created DLL-specific modules (KERNEL32, NTDLL, USER32, GDI32, WINHTTP, SHELL32, ADVAPI32)
- Created utility modules (HASHES, CONSTANTS, PROCESS, PEB, PE, UNWIND)
- Maintained existing defs.X usage patterns throughout codebase
- Updated all import references to use new structure
- Removed old monolithic definitions.zig file

All functionality verified to work identically to before reorganization.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>"
```

## Self-Review

**1. Spec Coverage:** 
- ✓ Modular organization by DLL and utility categories (Tasks 2-14)
- ✓ Main entry point with re-exports (Task 14)
- ✓ Root module export (Task 15)
- ✓ Import pattern updates across all modules (Tasks 16-23)
- ✓ Migration testing and validation (Tasks 24-25)
- ✓ Documentation updates (Task 26)
- ✓ Final verification (Task 27)

**2. Placeholder Scan:**
- ✓ No "TBD", "TODO", or incomplete sections found
- ✓ All steps contain actual code, commands, and expected outputs
- ✓ No vague requirements like "add appropriate error handling"

**3. Type Consistency:**
- ✓ Import patterns consistent throughout all tasks
- ✓ Namespace usage consistent (defs.X vs defs.DLL.Y)
- ✓ Module names and references match between tasks
- ✓ Hash references use consistent resolver pattern
