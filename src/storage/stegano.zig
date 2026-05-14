const std = @import("std");
const root = @import("../root.zig");
const dbg = root.common.dbg;

pub const BOF_MAGIC: u32 = 0xB0F0B0F0;

pub const BofHeader = packed struct {
    magic: u32,
    timestamp: u64,
    checksum: u32,
    size: u32,
};

/// Trích xuất payload ẩn trong file ảnh (EOF Steganography)
/// Tìm kiếm BOF_MAGIC ở cuối file ảnh
pub fn ExtractFromImage(image_data: []const u8) ?[]const u8 {
    dbg("Scanning image for steganographic payload...", .{});
    
    // Đơn giản hóa: Quét ngược từ cuối file lên để tìm Magic Bytes
    // Thực tế có thể dùng LSB (Least Significant Bit) phức tạp hơn
    if (image_data.len < @sizeOf(BofHeader)) return null;

    var i: usize = image_data.len - 4;
    while (i > 0) : (i -= 1) {
        const magic_ptr = @as(*const u32, @ptrCast(@alignCast(image_data[i .. i + 4])));
        if (magic_ptr.* == BOF_MAGIC) {
            dbg("Found BOF Magic at offset {d}", .{i});
            return image_data[i..]; // Trả về từ header trở đi
        }
    }
    
    dbg("No steganographic payload found.", .{});
    return null;
}
