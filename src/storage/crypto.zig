const std = @import("std");
const common = @import("../common.zig");
const stegano = @import("stegano.zig");
const dbg = common.dbg;

pub fn obf_xor(comptime input: anytype, comptime key: u8) [@sizeOf(@TypeOf(input.*))]u8 {
    @setEvalBranchQuota(10000);
    const T = @TypeOf(input.*);
    const len = @sizeOf(T);
    var output: [len]u8 = undefined;
    const input_bytes = std.mem.asBytes(input);
    for (0..len) |i| {
        output[i] = input_bytes[i] ^ key;
    }
    return output;
}

pub inline fn deobf(comptime len: usize, obfuscated: [len]u8, key: u8, out_buf: []u16) [*:0]const u16 {
    const out_bytes = std.mem.sliceAsBytes(out_buf);
    for (0..len) |i| {
        out_bytes[i] = obfuscated[i] ^ key;
    }
    // Ensure null termination for UTF-16
    const u16_len = len / 2;
    out_buf[u16_len - 1] = 0;
    return @ptrCast(out_buf);
}

pub inline fn deobf8(comptime len: usize, obfuscated: [len]u8, key: u8, out_buf: []u8) [*:0]const u8 {
    for (0..len) |i| {
        out_buf[i] = obfuscated[i] ^ key;
    }
    out_buf[len] = 0;
    return @ptrCast(out_buf);
}

pub fn reassembleInto(obfuscated: []const u8, dest: []u8) void {
    const frag_size = 9;
    var i: usize = 0;
    while (i + frag_size <= obfuscated.len) : (i += frag_size) {
        const index = @as(u32, obfuscated[i + 4]) | (@as(u32, obfuscated[i + 5]) << 8) | (@as(u32, obfuscated[i + 6]) << 16) | (@as(u32, obfuscated[i + 7]) << 24);
        if (index < dest.len) dest[index] = obfuscated[i + 8];
    }
}

pub fn processPayload(allocator: std.mem.Allocator, encrypted: []const u8, dest: []u8) !void {
    dbg("Starting payload processing (len: {d})", .{dest.len});
    const temp = try allocator.alloc(u8, encrypted.len);
    defer allocator.free(temp);
    const XOR_KEY = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37 };
    for (encrypted, 0..) |b, i| temp[i] = b ^ XOR_KEY[i % XOR_KEY.len];

    dbg("Reassembling jigsaw fragments...", .{});
    reassembleInto(temp, dest);

    dbg("Applying LCG layer...", .{});
    var lcg = @as(u32, 0x1337BEEF);
    for (dest, 0..) |b, i| {
        lcg = lcg *% 1103515245 +% 12345;
        dest[i] = b ^ @as(u8, @truncate(lcg));
    }
    if (dest.len >= 4) {
        dbg("Payload decryption complete. First 4 bytes: {X} {X} {X} {X}", .{ dest[0], dest[1], dest[2], dest[3] });
    } else if (dest.len > 0) {
        dbg("Payload decryption complete. First byte: {X}", .{dest[0]});
    } else {
        dbg("Payload decryption complete. (Empty)", .{});
    }
}

pub fn aes_ctr_xcrypt(key: [32]u8, iv: [16]u8, data: []u8) void {
    const aes = std.crypto.aes.Aes256.initEnc(key);
    var ctr = std.crypto.aes.Aes256.Ctr.init(aes, iv);
    ctr.xor(data, data);
}

pub fn chacha20_xcrypt(key: [32]u8, nonce: [12]u8, counter: u32, data: []u8) void {
    std.crypto.stream.chacha.ChaCha20IETF.xor(data, data, counter, key, nonce);
}

// Tính toán checksum đơn giản (djb2) để kiểm tra Integrity
pub fn calculateChecksum(data: []const u8) u32 {
    var hash: u32 = 5381;
    for (data) |b| {
        hash = ((hash << 5) +% hash) +% @as(u32, b); // hash * 33 + c
    }
    return hash;
}

/// Giải mã BOF dựa trên Timestamp (Time-based Decryption)
pub fn decryptBofPayload(allocator: std.mem.Allocator, raw_data: []const u8) ![]u8 {
    if (raw_data.len < @sizeOf(stegano.BofHeader)) return error.InvalidData;

    const header = @as(*const stegano.BofHeader, @ptrCast(@alignCast(raw_data.ptr)));
    if (header.magic != stegano.BOF_MAGIC) return error.InvalidMagic;

    dbg("BOF Header validated. Timestamp: {d}, Size: {d}", .{ header.timestamp, header.size });

    // Lấy Epoch Time làm khóa
    const epoch_key = @as(u32, @truncate(header.timestamp));

    const expected_total_size = @sizeOf(stegano.BofHeader) + header.size;
    if (raw_data.len < expected_total_size) return error.IncompleteData;

    const encrypted_payload = raw_data[@sizeOf(stegano.BofHeader)..expected_total_size];

    const decrypted = try allocator.alloc(u8, header.size);
    errdefer allocator.free(decrypted);

    // Thuật toán xoay bit kết hợp Epoch Key
    for (encrypted_payload, 0..) |b, i| {
        const rolling = epoch_key +% @as(u32, @intCast(i));
        const key_byte = @as(u8, @truncate(rolling));

        // ROR 3 (Right Rotation)
        const ror = (b >> 3) | (b << 5);
        decrypted[i] = ror ^ key_byte;
    }

    // Kiểm tra Integrity
    const calc_checksum = calculateChecksum(decrypted);
    if (calc_checksum != header.checksum) {
        dbg("INTEGRITY CHECK FAILED! Expected: 0x{X}, Got: 0x{X}", .{ header.checksum, calc_checksum });
        return error.IntegrityCheckFailed;
    }

    dbg("Integrity check passed. BOF Payload decrypted successfully.", .{});
    return decrypted;
}
