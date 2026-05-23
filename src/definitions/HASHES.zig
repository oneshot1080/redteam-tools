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
pub const H_BCRYPT = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("bcrypt.dll"));
pub const H_WINHTTP = additiveHashCI16(std.unicode.utf8ToUtf16LeStringLiteral("winhttp.dll"));

// ===================================================================
// Kernel32 Function Hashes
// ===================================================================
pub const H_VIRTUALALLOC = additiveHash("VirtualAlloc");
pub const H_VIRTUALPROTECT = additiveHash("VirtualProtect");
pub const H_CREATETHREAD = additiveHash("CreateThread");
pub const H_WAITFORSINGLEOBJECT = additiveHash("WaitForSingleObject");
pub const H_HEAPCREATE = additiveHash("HeapCreate");
pub const H_HEAPALLOC = additiveHash("HeapAlloc");
pub const H_HEAPFREE = additiveHash("HeapFree");
pub const H_HEAPDESTROY = additiveHash("HeapDestroy");
pub const H_GETPROCESSHEAP = additiveHash("GetProcessHeap");
pub const H_CLOSEHANDLE = additiveHash("CloseHandle");
pub const H_OPENPROCESS = additiveHash("OpenProcess");
pub const H_GETMODULEHANDLEW = additiveHash("GetModuleHandleW");
pub const H_GETPROCADDRESS = additiveHash("GetProcAddress");
pub const H_LOADLIBRARYW = additiveHash("LoadLibraryW");
pub const H_SLEEP = additiveHash("Sleep");
pub const H_GETTICKCOUNT64 = additiveHash("GetTickCount64");
pub const H_CREATEFILEW = additiveHash("CreateFileW");
pub const H_WRITEFILE = additiveHash("WriteFile");
pub const H_GETCOMMANDLINEW = additiveHash("GetCommandLineW");
pub const H_COMMANDLINETOARGVW = additiveHash("CommandLineToArgvW");
pub const H_LOCALFREE = additiveHash("LocalFree");
pub const H_GETSYSTEMINFO = additiveHash("GetSystemInfo");
pub const H_GLOBALMEMORYSTATUSEX = additiveHash("GlobalMemoryStatusEx");
pub const H_GETDISKFREESPACEEXW = additiveHash("GetDiskFreeSpaceExW");
pub const H_SETFILEPOINTER = additiveHash("SetFilePointer");
pub const H_GETVERSION = additiveHash("GetVersion");
pub const H_CREATEPROCESSW = additiveHash("CreateProcessW");
pub const H_CREATEPIPE = additiveHash("CreatePipe");
pub const H_READFILE = additiveHash("ReadFile");
pub const H_SETHANDLEINFORMATION = additiveHash("SetHandleInformation");
pub const H_GETEXITCODEPROCESS = additiveHash("GetExitCodeProcess");
pub const H_GETCURRENTPROCESSID = additiveHash("GetCurrentProcessId");
pub const H_GETCOMPUTERNAMEW = additiveHash("GetComputerNameW");
pub const H_EXITPROCESS = additiveHash("ExitProcess");
pub const H_GETFILESIZE = additiveHash("GetFileSize");
pub const H_DELETEFILEW = additiveHash("DeleteFileW");

// ===================================================================
// User32 Function Hashes
// ===================================================================
pub const H_REGISTERCLASSW = additiveHash("RegisterClassW");
pub const H_CREATEWINDOWEXW = additiveHash("CreateWindowExW");
pub const H_SETTIMER = additiveHash("SetTimer");
pub const H_GETMESSAGEW = additiveHash("GetMessageW");
pub const H_TRANSLATEMESSAGE = additiveHash("TranslateMessage");
pub const H_DISPATCHMESSAGEW = additiveHash("DispatchMessageW");
pub const H_DEFWINDOWPROCW = additiveHash("DefWindowProcW");
pub const H_POSTQUITMESSAGE = additiveHash("PostQuitMessage");
pub const H_DESTROYWINDOW = additiveHash("DestroyWindow");
pub const H_GETSYSTEMMETRICS = additiveHash("GetSystemMetrics");
pub const H_GETDESKTOPWINDOW = additiveHash("GetDesktopWindow");
pub const H_POSTTHREADMESSAGEW = additiveHash("PostThreadMessageW");
pub const H_ENUMCHILDWINDOWS = additiveHash("EnumChildWindows");
pub const H_ENUMWINDOWS = additiveHash("EnumWindows");
pub const H_GETWINDOWTHREADPROCESSID = additiveHash("GetWindowThreadProcessId");

// ===================================================================
// Ntdll Function Hashes
// ===================================================================
pub const H_NTALLOCATEVIRTUALMEMORY = additiveHash("NtAllocateVirtualMemory");
pub const H_NTFREEVIRTUALMEMORY = additiveHash("NtFreeVirtualMemory");
pub const H_NTCLOSE = additiveHash("NtClose");
pub const H_NTCREATETHREADEX = additiveHash("NtCreateThreadEx");
pub const H_NTQUERYINFORMATIONPROCESS = additiveHash("NtQueryInformationProcess");
pub const H_NTDELAYEXECUTION = additiveHash("NtDelayExecution");
pub const H_NTPROTECTVIRTUALMEMORY = additiveHash("NtProtectVirtualMemory");
pub const H_NTWRITEVIRTUALMEMORY = additiveHash("NtWriteVirtualMemory");
pub const H_NTOPENPROCESS = additiveHash("NtOpenProcess");
pub const H_NTOPENTHREAD = additiveHash("NtOpenThread");
pub const H_NTSUSPENDTHREAD = additiveHash("NtSuspendThread");
pub const H_NTRESUMETHREAD = additiveHash("NtResumeThread");
pub const H_NTGETCONTEXTTHREAD = additiveHash("NtGetContextThread");
pub const H_NTSETCONTEXTTHREAD = additiveHash("NtSetContextThread");
pub const H_NTQUERYVIRTUALMEMORY = additiveHash("NtQueryVirtualMemory");
pub const H_NTREADVIRTUALMEMORY = additiveHash("NtReadVirtualMemory");
pub const H_NTQUERYSYSTEMINFORMATION = additiveHash("NtQuerySystemInformation");
pub const H_NTTERMINATEPROCESS = additiveHash("NtTerminateProcess");

// ===================================================================
// Win32U Function Hashes
// ===================================================================
pub const H_NTUSERGETASYNCKEYSTATE = additiveHash("NtUserGetAsyncKeyState");

// ===================================================================
// BCrypt Function Hashes
// ===================================================================
pub const H_BCRYPTOPENALGORITHMPROVIDER = additiveHash("BCryptOpenAlgorithmProvider");
pub const H_BCRYPTSETPROPERTY = additiveHash("BCryptSetProperty");
pub const H_BCRYPTGETPROPERTY = additiveHash("BCryptGetProperty");
pub const H_BCRYPTGENERATESYMMETRICKEY = additiveHash("BCryptGenerateSymmetricKey");
pub const H_BCRYPTENCRYPT = additiveHash("BCryptEncrypt");
pub const H_BCRYPTDECRYPT = additiveHash("BCryptDecrypt");
pub const H_BCRYPTCLOSEALGORITHMPROVIDER = additiveHash("BCryptCloseAlgorithmProvider");
pub const H_BCRYPTDESTROYKEY = additiveHash("BCryptDestroyKey");

// ===================================================================
// WinHttp Function Hashes
// ===================================================================
pub const H_WINHTTPOPEN = additiveHash("WinHttpOpen");
pub const H_WINHTTPCONNECT = additiveHash("WinHttpConnect");
pub const H_WINHTTPOPENREQUEST = additiveHash("WinHttpOpenRequest");
pub const H_WINHTTPSENDREQUEST = additiveHash("WinHttpSendRequest");
pub const H_WINHTTPRECEIVERESPONSE = additiveHash("WinHttpReceiveResponse");
pub const H_WINHTTPQUERYDATAAVAILABLE = additiveHash("WinHttpQueryDataAvailable");
pub const H_WINHTTPREADDATA = additiveHash("WinHttpReadData");
pub const H_WINHTTPCLOSEHANDLE = additiveHash("WinHttpCloseHandle");
pub const H_WINHTTPSETOPTION = additiveHash("WinHttpSetOption");

// ===================================================================
// Advapi32 Function Hashes
// ===================================================================
pub const H_REGOPENKEYEXW = additiveHash("RegOpenKeyExW");
pub const H_REGCLOSEKEY = additiveHash("RegCloseKey");

// ===================================================================
// Gdi32 Function Hashes
// ===================================================================
pub const H_GETSTOCKOBJECT = additiveHash("GetStockObject");
pub const H_BITBLT = additiveHash("BitBlt");
pub const H_CREATECOMPATIBLEDC = additiveHash("CreateCompatibleDC");
pub const H_CREATECOMPATIBLEBITMAP = additiveHash("CreateCompatibleBitmap");
pub const H_SELECTOBJECT = additiveHash("SelectObject");
pub const H_DELETEOBJECT = additiveHash("DeleteObject");
pub const H_DELETEDC = additiveHash("DeleteDC");
pub const H_GETDIBITS = additiveHash("GetDIBits");
pub const H_GETWINDOWDC = additiveHash("GetWindowDC");
pub const H_RELEASEDC = additiveHash("ReleaseDC");

// ===================================================================
// Additional System Hashes
// ===================================================================
pub const H_RTLUSERTHREADSTART = additiveHash("RtlUserThreadStart");
pub const H_BASETHREADINITTHUNK = additiveHash("BaseThreadInitThunk");
