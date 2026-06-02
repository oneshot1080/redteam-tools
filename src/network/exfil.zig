const std = @import("std");

pub const CHUNK_HEADER = extern struct {
    file_id: u64,
    chunk_index: u32,
    total_chunks: u32,
    data_size: u32,
    checksum: u32,
    nonce: [12]u8,
};

pub const RESUME_STATE = extern struct {
    magic: u32 = 0x53544154,
    file_path_hash: u64,
    last_offset: u64,
    chunk_index: u32,
    key: [32]u8,
    reserved: [16]u8 = [_]u8{0} ** 16,
};

pub const CHUNK_SIZE = 512 * 1024; // 512KB
pub const EXFIL_THRESHOLD = 5 * 1024 * 1024; // 5MB
