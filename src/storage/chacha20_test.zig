const std = @import("std");
const crypto = @import("crypto.zig");

test "chacha20 encryption/decryption consistency" {
    const key = [_]u8{0} ** 32;
    const nonce = [_]u8{0} ** 12;
    var data = "Hello, Stealthy World!".*;
    const original = data;

    // Standard ChaCha20 XOR transform
    crypto.chacha20_xcrypt(key, nonce, 1, &data);
    try std.testing.expect(!std.mem.eql(u8, &data, &original));

    crypto.chacha20_xcrypt(key, nonce, 1, &data);
    try std.testing.expect(std.mem.eql(u8, &data, &original));
}
