// CONSTANTS.zig - Windows constants organized by category
// Contains system information, PE characteristics, and other Windows constants

// ===================================================================
// System Information Classes
// ===================================================================
pub const SystemProcessInformation = 5;

// ===================================================================
// PE Section Characteristics
// ===================================================================
pub const IMAGE_SCN_MEM_EXECUTE = 0x20000000;

// ===================================================================
// GDI & Screen Capture Constants
// ===================================================================
pub const SRCCOPY: u32 = 0x00CC0020;
pub const BI_RGB: u32 = 0;
pub const DIB_RGB_COLORS: u32 = 0;

// ===================================================================
// Memory Management Constants
// ===================================================================
pub const MEM_COMMIT = 0x1000;
pub const MEM_RESERVE = 0x2000;
pub const MEM_IMAGE = 0x1000000;
pub const PAGE_READWRITE = 0x04;
pub const PAGE_EXECUTE_READ = 0x20;
pub const HEAP_CREATE_ENABLE_EXECUTE = 0x00040000;

// ===================================================================
// Toolhelp32 Snapshots
// ===================================================================
pub const TH32CS_SNAPPROCESS = 0x00000002;
pub const TH32CS_SNAPTHREAD = 0x00000004;
pub const TH32CS_SNAPMODULE = 0x00000008;

// ===================================================================
// Access Rights
// ===================================================================
pub const PROCESS_ALL_ACCESS = 0x1FFFFF;
pub const THREAD_ALL_ACCESS = 0x1FFFFF;

// ===================================================================
// Win64 Unwind Operation Codes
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
