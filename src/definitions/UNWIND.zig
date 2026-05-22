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

// Additional unwind operations for stack spoofing
pub const UWOP_SAVE_NONVOL_BIG = UWOP_SAVE_NONVOL_FAR;
pub const UWOP_SAVE_XMM128BIG = UWOP_SAVE_XMM128_FAR;

// Helper functions for unwind operations
pub inline fn getUnwindOp(unwind_code: u8) u8 {
    return unwind_code >> 4;
}

pub inline fn getOpInfo(unwind_code: u8) u8 {
    return unwind_code & 0xF;
}
