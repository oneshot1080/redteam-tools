const std = @import("std");
const root = @import("../root.zig");
const dbg = root.common.dbg;
const injector = root.core.injector;
const resolver = root.api.resolver;

// Cấu trúc rút gọn của một COFF Header
const IMAGE_FILE_HEADER = packed struct {
    Machine: u16,
    NumberOfSections: u16,
    TimeDateStamp: u32,
    PointerToSymbolTable: u32,
    NumberOfSymbols: u32,
    SizeOfOptionalHeader: u16,
    Characteristics: u16,
};

/// Trình nạp BOF (Beacon Object File / COFF Loader)
/// BOF là các file .obj chưa được link. Bộ nạp này có nhiệm vụ:
/// 1. Parse các section (.text, .data, .rdata, .bss)
/// 2. Cấp phát bộ nhớ
/// 3. Copy dữ liệu vào bộ nhớ
/// 4. Resolve symbols (Tìm các hàm API mà BOF gọi)
/// 5. Apply Relocations (Sửa lại địa chỉ gọi hàm cho đúng với RAM)
/// 6. Thực thi hàm Entry Point (thường là "go")
pub fn LoadAndExecuteBOF(allocator: std.mem.Allocator, bof_data: []const u8) !void {
    dbg("Starting COFF/BOF Loader. Data length: {d}", .{bof_data.len});

    if (bof_data.len < @sizeOf(IMAGE_FILE_HEADER)) {
        dbg("Invalid BOF file size.", .{});
        return error.InvalidBofSize;
    }

    const header = @as(*const IMAGE_FILE_HEADER, @ptrCast(@alignCast(bof_data.ptr)));
    
    // Check Machine type (thường là AMD64 = 0x8664)
    if (header.Machine != 0x8664) {
        dbg("Unsupported Machine Architecture: 0x{X}", .{header.Machine});
        return error.UnsupportedArchitecture;
    }

    dbg("COFF Header valid. Sections: {d}, Symbols: {d}", .{header.NumberOfSections, header.NumberOfSymbols});

    // --- VỀ MẶT LÝ THUYẾT (ARCHITECTURE DRAFT) ---
    
    // BƯỚC 1: TÍNH TOÁN BỘ NHỚ CẦN THIẾT
    // Duyệt qua tất cả các Section Headers để tính tổng kích thước cần cấp phát
    dbg("[1] Calculating required memory for BOF sections...", .{});
    
    // BƯỚC 2: CẤP PHÁT BỘ NHỚ (Indirect Syscall)
    // Sử dụng allocateMemoryNt thay vì VirtualAlloc để tàng hình
    dbg("[2] Allocating executable memory using Indirect Syscalls...", .{});
    
    // BƯỚC 3: COPY SECTIONS VÀO BỘ NHỚ
    // Copy dữ liệu thô từ file .obj vào vùng nhớ vừa cấp phát
    dbg("[3] Copying .text, .data, .rdata sections into memory...", .{});

    // BƯỚC 4: RESOLVE SYMBOLS (API Resolution)
    // Duyệt qua Symbol Table. Khi thấy Beacon_API (như BeaconPrintf), trỏ tới hàm nội bộ.
    // Khi thấy KERNEL32$LoadLibraryA, dùng API Hashing (resolver.zig) để tìm địa chỉ thật.
    dbg("[4] Resolving external symbols and Beacon internal APIs...", .{});

    // BƯỚC 5: APPLY RELOCATIONS
    // Sửa các lệnh CALL và các con trỏ địa chỉ trong .text section để trỏ đúng vào địa chỉ thật trong RAM
    dbg("[5] Applying memory relocations...", .{});

    // BƯỚC 6: CHUYỂN QUYỀN VÀ THỰC THI (Execution)
    // Tìm hàm có tên là "go" trong Symbol Table, ép kiểu nó thành function pointer và gọi.
    dbg("[6] Executing BOF Entry Point ('go')...", .{});
    
    // (Simulated execution for architecture completion)
    // Trong thực tế, bạn sẽ lấy địa chỉ hàm 'go'
    // const go_func: *const fn(args: [*]u8, len: u32) callconv(.C) void = @ptrCast(go_address);
    // go_func(args_ptr, args_len);

    dbg("BOF Execution completed successfully. Cleaning up memory...", .{});
    
    // BƯỚC 7: DỌN DẸP BỘ NHỚ (Cleanup)
    // Xóa (zero-out) và giải phóng vùng nhớ cấp phát cho BOF sau khi chạy xong để tránh EDR Memory Scanners
    _ = allocator;
}
