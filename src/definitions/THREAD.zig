// THREAD.zig - Thread and Context definitions

const std = @import("std");

pub const CLIENT_ID = extern struct {
    UniqueProcess: ?*anyopaque,
    UniqueThread: ?*anyopaque,
};

pub const SYSTEM_THREAD_INFORMATION = extern struct {
    KernelTime: i64,
    UserTime: i64,
    CreateTime: i64,
    WaitTime: u32,
    StartAddress: ?*anyopaque,
    ClientId: CLIENT_ID,
    Priority: i32,
    BasePriority: i32,
    ContextSwitches: u32,
    ThreadState: u32,
    WaitReason: u32,
};

pub const CONTEXT_AMD64 = 0x100000;
pub const CONTEXT_CONTROL = (CONTEXT_AMD64 | 0x1);
pub const CONTEXT_INTEGER = (CONTEXT_AMD64 | 0x2);
pub const CONTEXT_SEGMENTS = (CONTEXT_AMD64 | 0x4);
pub const CONTEXT_FLOATING_POINT = (CONTEXT_AMD64 | 0x8);
pub const CONTEXT_DEBUG_REGISTERS = (CONTEXT_AMD64 | 0x10);
pub const CONTEXT_FULL = (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT);
pub const CONTEXT_ALL = (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS);

pub const M128A = extern struct {
    Low: u64,
    High: i64,
};

pub const XMM_SAVE_AREA32 = extern struct {
    ControlWord: u16,
    StatusWord: u16,
    TagWord: u8,
    Reserved1: u8,
    ErrorOpcode: u16,
    ErrorOffset: u32,
    ErrorSelector: u16,
    Reserved2: u16,
    DataOffset: u32,
    DataSelector: u16,
    Reserved3: u16,
    MxCsr: u32,
    MxCsr_Mask: u32,
    FloatRegisters: [8]M128A,
    XmmRegisters: [16]M128A,
    Reserved4: [96]u8,
};

pub const CONTEXT = extern struct {
    P1Home: u64,
    P2Home: u64,
    P3Home: u64,
    P4Home: u64,
    P5Home: u64,
    P6Home: u64,

    ContextFlags: u32,
    MxCsr: u32,

    SegCs: u16,
    SegDs: u16,
    SegEs: u16,
    SegFs: u16,
    SegGs: u16,
    SegSs: u16,
    EFlags: u32,

    Dr0: u64,
    Dr1: u64,
    Dr2: u64,
    Dr3: u64,
    Dr6: u64,
    Dr7: u64,

    Rax: u64,
    Rcx: u64,
    Rdx: u64,
    Rbx: u64,
    Rsp: u64,
    Rbp: u64,
    Rsi: u64,
    Rdi: u64,
    R8: u64,
    R9: u64,
    R10: u64,
    R11: u64,
    R12: u64,
    R13: u64,
    R14: u64,
    R15: u64,

    Rip: u64,

    DUMMYUNIONNAME: extern union {
        FltSave: XMM_SAVE_AREA32,
        Header: [2]M128A,
    },

    VectorRegister: [26]M128A,
    VectorControl: u64,

    DebugControl: u64,
    LastBranchToRip: u64,
    LastBranchFromRip: u64,
    LastExceptionToRip: u64,
    LastExceptionFromRip: u64,
};
