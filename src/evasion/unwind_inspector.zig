// unwind_inspector.zig - Windows Runtime Function table analyzer for stack spoofing
// Based on SilentMoonwalk UnwindInspector implementation

const std = @import("std");
const common = @import("../common.zig");
const resolver = @import("../resolver.zig");
const defs = @import("../definitions/definitions.zig");
const PE = defs.PE;
const UNWIND = defs.UNWIND;
const dbg = common.dbg;

// ===================================================================
// Constants for gadget hunting
// ===================================================================
const ADD_RSP_BASE: u32 = 0x4883C4; // add rsp, imm8 (48 83 C4 XX)
const RET: u8 = 0xC3;
const JMP_RBX: u16 = 0x23FF; // jmp [rbx] (FF 23)

// ===================================================================
// Registry constants for unwind analysis
// ===================================================================
const RAX = 0;
const RCX = 1;
const RDX = 2;
const RBX = 3;
const RSP = 4;
const RBP = 5;
const RSI = 6;
const RDI = 7;
const R8 = 8;
const R9 = 9;
const R10 = 10;
const R11 = 11;
const R12 = 12;
const R13 = 13;
const R14 = 14;
const R15 = 15;

// ===================================================================
// Error types
// ===================================================================
pub const Error = error{
    FunctionNotFound,
    UnsuitableFrame,
    ModuleNotFound,
};

// ===================================================================
// Helper functions for unwinding
// ===================================================================
inline fn Version(flags: u8) u8 {
    return flags & 0x7;
}

inline fn BitChainInfo(flags: u8) bool {
    return (flags & 0x4) != 0;
}

inline fn BitEHandler(flags: u8) bool {
    return (flags & 0x1) != 0;
}

inline fn BitUHandler(flags: u8) bool {
    return (flags & 0x2) != 0;
}

// ===================================================================
// Get Exception Directory Address
// ===================================================================
fn GetExceptionDirectoryAddress(moduleBase: usize, outSize: *u32) usize {
    const base = moduleBase;
    const dos = @as(*const PE.IMAGE_DOS_HEADER, @ptrFromInt(base));
    const nt = @as(*const PE.IMAGE_NT_HEADERS64, @ptrFromInt(base + @as(usize, @intCast(dos.e_lfanew))));

    const exception_dir = nt.OptionalHeader.DataDirectory[3]; // Exception directory is index 3
    if (exception_dir.VirtualAddress == 0) return 0;

    outSize.* = exception_dir.Size;
    return base + exception_dir.VirtualAddress;
}

// ===================================================================
// Find Runtime Function by Address
// ===================================================================
pub fn RTFindFunctionByAddress(moduleBase: usize, functionOffset: u64) !*const defs.RUNTIME_FUNCTION {
    var size: u32 = 0;
    const runtimeFunctionTable = @as([*]const defs.RUNTIME_FUNCTION, @ptrFromInt(GetExceptionDirectoryAddress(moduleBase, &size)));

    const numFunctions = size / @sizeOf(defs.RUNTIME_FUNCTION);
    for (0..numFunctions) |i| {
        if (runtimeFunctionTable[i].BeginAddress == @as(u32, @intCast(functionOffset))) {
            return &runtimeFunctionTable[i];
        }
    }
    return Error.FunctionNotFound;
}

// ===================================================================
// Find Runtime Function by Index
// ===================================================================
pub fn RTFindFunctionByIndex(moduleBase: usize, index: u32) !*const defs.RUNTIME_FUNCTION {
    var size: u32 = 0;
    const runtimeFunctionTable = @as([*]const defs.RUNTIME_FUNCTION, @ptrFromInt(GetExceptionDirectoryAddress(moduleBase, &size)));

    const numFunctions = size / @sizeOf(defs.RUNTIME_FUNCTION);
    if (index >= numFunctions) return Error.ModuleNotFound;

    return &runtimeFunctionTable[index];
}

// ===================================================================
// Get Stack Frame Size (with SET_FPREG handling)
// ===================================================================
pub fn GetStackFrameSize(moduleBase: usize, unwindInfoPtr: *const anyopaque, targetStackOffset: *u32) u32 {
    const unwindInfo = @as(*const defs.UNWIND_INFO, @ptrCast(@alignCast(unwindInfoPtr)));
    var offset: u32 = 0;
    var frameSize: u32 = 0;
    var nodeIndex: u32 = 0;
    const countOfCodes = unwindInfo.CountOfCodes;
    var UWOP_SET_FPREG_HIT = false;

    // Skip to unwind codes
    var unwindCodePtr = @as([*]const u16, @ptrFromInt(@intFromPtr(&unwindInfo.UnwindCode)));

    while (nodeIndex < countOfCodes) : (nodeIndex += 1) {
        frameSize = 0;
        const unwindCodeVal = unwindCodePtr[0];
        const unwindOp = UNWIND.getUnwindOp(@as(u8, @truncate(unwindCodeVal)));
        const opInfo = UNWIND.getOpInfo(@as(u8, @truncate(unwindCodeVal)));

        switch (unwindOp) {
            UNWIND.UWOP_PUSH_NONVOL => {
                if (opInfo == RSP and !UWOP_SET_FPREG_HIT) {
                    return 0;
                }
                offset += 8;
            },
            UNWIND.UWOP_ALLOC_LARGE => {
                unwindCodePtr += 1;
                nodeIndex += 1;
                const allocInfo = unwindCodePtr[0];
                frameSize = allocInfo & 0xFFFF;

                if (opInfo == 0) {
                    frameSize *= 8;
                } else {
                    unwindCodePtr += 1;
                    nodeIndex += 1;
                    const allocInfoHigh = unwindCodePtr[0];
                    frameSize += @as(u32, @intCast(allocInfoHigh & 0xFFFF)) << 16;
                }
                offset += frameSize;
            },
            UNWIND.UWOP_ALLOC_SMALL => {
                offset += 8 * (opInfo + 1);
            },
            UNWIND.UWOP_SET_FPREG => {
                if (BitEHandler(unwindInfo.VerFlags) and BitChainInfo(unwindInfo.VerFlags)) {
                    return 0;
                }
                UWOP_SET_FPREG_HIT = true;
                const frameOffset = unwindInfo.FrameRegOffset & 0xF;
                frameSize = @as(i32, -0x10) * @as(i32, frameOffset);
                offset += @as(u32, @bitCast(frameSize));
            },
            UNWIND.UWOP_SAVE_NONVOL => {
                if (opInfo == RBP or opInfo == RSP) {
                    return 0;
                }
                unwindCodePtr += 1;
                nodeIndex += 1;
            },
            UNWIND.UWOP_SAVE_NONVOL_BIG => {
                if (opInfo == RBP or opInfo == RSP) {
                    return 0;
                }
                unwindCodePtr += 2;
                nodeIndex += 2;
            },
            UNWIND.UWOP_EPILOG, UNWIND.UWOP_SPARE_CODE => {
                unwindCodePtr += 1;
                nodeIndex += 1;
            },
            UNWIND.UWOP_SAVE_XMM128 => {
                unwindCodePtr += 1;
                nodeIndex += 1;
            },
            UNWIND.UWOP_SAVE_XMM128BIG => {
                unwindCodePtr += 2;
                nodeIndex += 2;
            },
            UNWIND.UWOP_PUSH_MACHFRAME => {
                if (opInfo == 0) {
                    offset += 0x40;
                } else {
                    offset += 0x48;
                }
            },
            else => {},
        }
        unwindCodePtr += 1;
    }

    // Handle chained unwind info
    if (BitChainInfo(unwindInfo.VerFlags)) {
        nodeIndex = unwindInfo.CountOfCodes;
        if ((nodeIndex & 1) != 0) {
            nodeIndex += 1;
        }
        const chainedFunction = @as(*const defs.RUNTIME_FUNCTION, @ptrFromInt(@intFromPtr(&unwindInfo.UnwindCode) + nodeIndex * 2));
        const chainedUnwindInfo = @as(*const defs.UNWIND_INFO, @ptrFromInt(moduleBase + chainedFunction.UnwindData));
        return GetStackFrameSize(moduleBase, chainedUnwindInfo, targetStackOffset);
    }

    targetStackOffset.* = offset;
    return @intFromBool(UWOP_SET_FPREG_HIT);
}

// ===================================================================
// Get Stack Frame Size (ignoring SET_FPREG)
// ===================================================================
pub fn GetStackFrameSizeIgnoringSetFpreg(moduleBase: usize, unwindInfoPtr: *const anyopaque, targetStackOffset: *u32) u32 {
    const unwindInfo = @as(*const defs.UNWIND_INFO, @ptrCast(@alignCast(unwindInfoPtr)));
    var offset: u32 = 0;
    var frameSize: u32 = 0;
    var nodeIndex: u32 = 0;
    const countOfCodes = unwindInfo.CountOfCodes;

    // Skip to unwind codes
    var unwindCodePtr = @as([*]const u16, @ptrFromInt(@intFromPtr(&unwindInfo.UnwindCode)));

    while (nodeIndex < countOfCodes) : (nodeIndex += 1) {
        frameSize = 0;
        const unwindCodeVal = unwindCodePtr[0];
        const unwindOp = UNWIND.getUnwindOp(@as(u8, @truncate(unwindCodeVal)));
        const opInfo = UNWIND.getOpInfo(@as(u8, @truncate(unwindCodeVal)));

        switch (unwindOp) {
            UNWIND.UWOP_PUSH_NONVOL => {
                if (opInfo == RSP) {
                    return 0;
                }
                offset += 8;
            },
            UNWIND.UWOP_ALLOC_LARGE => {
                unwindCodePtr += 1;
                nodeIndex += 1;
                const allocInfo = unwindCodePtr[0];
                frameSize = allocInfo & 0xFFFF;

                if (opInfo == 0) {
                    frameSize *= 8;
                } else {
                    unwindCodePtr += 1;
                    nodeIndex += 1;
                    const allocInfoHigh = unwindCodePtr[0];
                    frameSize += @as(u32, @intCast(allocInfoHigh & 0xFFFF)) << 16;
                }
                offset += frameSize;
            },
            UNWIND.UWOP_ALLOC_SMALL => {
                offset += 8 * (opInfo + 1);
            },
            UNWIND.UWOP_SET_FPREG => {
                // IGNORED for SYNTHETIC frames
            },
            UNWIND.UWOP_SAVE_NONVOL => {
                if (opInfo == RSP) {
                    return 0;
                }
                unwindCodePtr += 1;
                nodeIndex += 1;
            },
            UNWIND.UWOP_SAVE_NONVOL_BIG => {
                if (opInfo == RSP) {
                    return 0;
                }
                unwindCodePtr += 2;
                nodeIndex += 2;
            },
            UNWIND.UWOP_EPILOG, UNWIND.UWOP_SPARE_CODE => {
                unwindCodePtr += 1;
                nodeIndex += 1;
            },
            UNWIND.UWOP_SAVE_XMM128 => {
                unwindCodePtr += 1;
                nodeIndex += 1;
            },
            UNWIND.UWOP_SAVE_XMM128BIG => {
                unwindCodePtr += 2;
                nodeIndex += 2;
            },
            UNWIND.UWOP_PUSH_MACHFRAME => {
                if (opInfo == 0) {
                    offset += 0x40;
                } else {
                    offset += 0x48;
                }
            },
            else => {},
        }
        unwindCodePtr += 1;
    }

    // Handle chained unwind info
    if (BitChainInfo(unwindInfo.VerFlags)) {
        nodeIndex = unwindInfo.CountOfCodes;
        if ((nodeIndex & 1) != 0) {
            nodeIndex += 1;
        }
        const chainedFunction = @as(*const defs.RUNTIME_FUNCTION, @ptrFromInt(@intFromPtr(&unwindInfo.UnwindCode) + nodeIndex * 2));
        const chainedUnwindInfo = @as(*const defs.UNWIND_INFO, @ptrFromInt(moduleBase + chainedFunction.UnwindData));
        return GetStackFrameSizeIgnoringSetFpreg(moduleBase, chainedUnwindInfo, targetStackOffset);
    }

    targetStackOffset.* = offset;
    return offset;
}

// ===================================================================
// Get Stack Frame Size where RBP is pushed
// ===================================================================
pub fn GetStackFrameSizeWhereRbpIsPushed(moduleBase: usize, unwindInfoPtr: *const anyopaque, targetStackOffset: *u32) u32 {
    const unwindInfo = @as(*const defs.UNWIND_INFO, @ptrCast(@alignCast(unwindInfoPtr)));
    var offset: u32 = 0;
    var frameSize: u32 = 0;
    var nodeIndex: u32 = 0;
    const countOfCodes = unwindInfo.CountOfCodes;
    var RBP_PUSHED = false;
    var saveStackOffset: u32 = 0;

    // Skip to unwind codes
    var unwindCodePtr = @as([*]const u16, @ptrFromInt(@intFromPtr(&unwindInfo.UnwindCode)));

    while (nodeIndex < countOfCodes) : (nodeIndex += 1) {
        frameSize = 0;
        const unwindCodeVal = unwindCodePtr[0];
        const unwindOp = UNWIND.getUnwindOp(@as(u8, @truncate(unwindCodeVal)));
        const opInfo = UNWIND.getOpInfo(@as(u8, @truncate(unwindCodeVal)));

        switch (unwindOp) {
            UNWIND.UWOP_PUSH_NONVOL => {
                if (opInfo == RSP) {
                    return 0;
                }
                if (opInfo == RBP and RBP_PUSHED) {
                    return 0;
                } else if (opInfo == RBP) {
                    saveStackOffset = offset;
                    RBP_PUSHED = true;
                }
                offset += 8;
            },
            UNWIND.UWOP_ALLOC_LARGE => {
                unwindCodePtr += 1;
                nodeIndex += 1;
                const allocInfo = unwindCodePtr[0];
                frameSize = allocInfo & 0xFFFF;

                if (opInfo == 0) {
                    frameSize *= 8;
                } else {
                    unwindCodePtr += 1;
                    nodeIndex += 1;
                    const allocInfoHigh = unwindCodePtr[0];
                    frameSize += @as(u32, @intCast(allocInfoHigh & 0xFFFF)) << 16;
                }
                offset += frameSize;
            },
            UNWIND.UWOP_ALLOC_SMALL => {
                offset += 8 * (opInfo + 1);
            },
            UNWIND.UWOP_SET_FPREG => {
                return 0;
            },
            UNWIND.UWOP_SAVE_NONVOL => {
                if (opInfo == RSP) {
                    return 0;
                }

                unwindCodePtr += 1;
                nodeIndex += 1;

                if (opInfo != RBP) {
                    unwindCodePtr -= 1;
                    nodeIndex -= 1;
                } else if (RBP_PUSHED) {
                    return 0;
                } else {
                    RBP_PUSHED = true;
                    saveStackOffset = offset;
                }
            },
            UNWIND.UWOP_SAVE_NONVOL_BIG => {
                if (opInfo == RSP) {
                    return 0;
                }

                unwindCodePtr += 2;
                nodeIndex += 2;

                if (opInfo == RBP and !RBP_PUSHED) {
                    RBP_PUSHED = true;
                    saveStackOffset = offset;
                }
            },
            UNWIND.UWOP_EPILOG, UNWIND.UWOP_SPARE_CODE => {
                unwindCodePtr += 1;
                nodeIndex += 1;
            },
            UNWIND.UWOP_SAVE_XMM128 => {
                unwindCodePtr += 1;
                nodeIndex += 1;
            },
            UNWIND.UWOP_SAVE_XMM128BIG => {
                unwindCodePtr += 2;
                nodeIndex += 2;
            },
            UNWIND.UWOP_PUSH_MACHFRAME => {
                if (opInfo == 0) {
                    offset += 0x40;
                } else {
                    offset += 0x48;
                }
            },
            else => {},
        }
        unwindCodePtr += 1;
    }

    // Handle chained unwind info
    if (BitChainInfo(unwindInfo.VerFlags)) {
        nodeIndex = unwindInfo.CountOfCodes;
        if ((nodeIndex & 1) != 0) {
            nodeIndex += 1;
        }
        const chainedFunction = @as(*const defs.RUNTIME_FUNCTION, @ptrFromInt(@intFromPtr(&unwindInfo.UnwindCode) + nodeIndex * 2));
        const chainedUnwindInfo = @as(*const defs.UNWIND_INFO, @ptrFromInt(moduleBase + chainedFunction.UnwindData));
        return GetStackFrameSizeWhereRbpIsPushed(moduleBase, chainedUnwindInfo, targetStackOffset);
    }

    targetStackOffset.* = saveStackOffset;
    return saveStackOffset;
}

// ===================================================================
// Find Suitable Frame for Stack Spoofing
// ===================================================================
pub const SuitableFrame = struct {
    functionAddress: usize,
    frameSize: u32,
    unwindInfo: *const defs.UNWIND_INFO,
};

pub fn findSuitableFrame(ntdllBase: usize, functionOffset: u64) !SuitableFrame {
    const rtFunction = RTFindFunctionByAddress(ntdllBase, functionOffset) catch |err| {
        dbg("Function not found: {}", .{err});
        return err;
    };
    const unwindInfo = @as(*const defs.UNWIND_INFO, @ptrFromInt(ntdllBase + rtFunction.UnwindData));
    var frameSize: u32 = 0;

    const status = GetStackFrameSize(ntdllBase, unwindInfo, &frameSize);
    if (status == 0) return error.UnsuitableFrame;

    return SuitableFrame{
        .functionAddress = ntdllBase + rtFunction.BeginAddress,
        .frameSize = frameSize,
        .unwindInfo = unwindInfo,
    };
}

// ===================================================================
// Find Gadget in Module
// ===================================================================
pub const GadgetInfo = extern struct {
    address: usize,
    frameSize: u32,
};

pub fn FindGadget(moduleBase: usize, gadgetType: u32) !GadgetInfo {
    var size: u32 = 0;
    const runtimeFunctionTable = @as([*]const defs.RUNTIME_FUNCTION, @ptrFromInt(GetExceptionDirectoryAddress(moduleBase, &size)));
    const numFunctions = size / @sizeOf(defs.RUNTIME_FUNCTION);

    // Pattern matching for gadgets
    // const addRspBase: u32 = ADD_RSP_BASE;
    const retByte: u8 = RET;
    // const jmpRbxPattern: u16 = JMP_RBX;

    for (0..numFunctions) |i| {
        const rtFunc = runtimeFunctionTable[i];
        const beginAddr = moduleBase + rtFunc.BeginAddress;
        const endAddr = moduleBase + rtFunc.EndAddress;
        const unwindInfoAddr = @as(*const defs.UNWIND_INFO, @ptrFromInt(moduleBase + rtFunc.UnwindData));

        // Search for ADD_RSP gadget
        if (gadgetType == 1) {
            var addr: usize = beginAddr;
            while (addr < endAddr - 5) : (addr += 1) {
                const mem = @as([*]const u8, @ptrFromInt(addr));

                if (mem[0] == 0x48 and mem[1] == 0x83 and mem[2] == 0xC4 and mem[4] == retByte) {
                    // Found: add rsp, imm8; ret
                    var stackSize: u32 = 0;
                    if (GetStackFrameSizeIgnoringSetFpreg(moduleBase, unwindInfoAddr, &stackSize) != 0) {
                        return GadgetInfo{
                            .address = addr,
                            .frameSize = stackSize,
                        };
                    }
                }
            }
        }

        // Search for JMP [RBX] gadget
        if (gadgetType == 0) {
            var addr: usize = beginAddr;
            while (addr < endAddr - 2) : (addr += 1) {
                const mem = @as([*]const u8, @ptrFromInt(addr));

                if (mem[0] == 0xFF and mem[1] == 0x23) {
                    // Found: jmp [rbx]
                    var stackSize: u32 = 0;
                    if (GetStackFrameSizeIgnoringSetFpreg(moduleBase, unwindInfoAddr, &stackSize) != 0) {
                        return GadgetInfo{
                            .address = addr,
                            .frameSize = stackSize,
                        };
                    }
                }
            }
        }
    }

    return error.GadgetNotFound;
}
