const std = @import("std");

fn swap(a: *u8, b: *u8) void {
    const temp: u8 = a.*;
    a.* = b.*;
    b.* = temp;
}

fn ksa(s: []u8, key: []u8) void {
    for (0..256) |i| {
        s[i] = @intCast(i);
    }

    var j: u8 = 0;

    for (0..256) |i| {
        j = j +% s[i] +% key[i % key.len];
        swap(&s[i], &s[j]);
    }
}

fn prga(s: []u8, data: []u8) void {
    var i: u8 = 0;
    var j: u8 = 0;
    for (0..data.len) |k| {
        i = i +% 1;
        j = j +% s[i];

        swap(&s[i], &s[j]);

        const keystream_byte: u8 = s[s[i] +% s[j]];
        data[k] ^= keystream_byte;
    }
}

pub fn main() !void {
    var s: [256]u8 = undefined;
    var key = "SecretKey".*;
    var data = "Hello from very super secret text".*;

    std.debug.print("Original: {s}\n", .{data});
    ksa(&s, &key);
    prga(&s, &data);

    std.debug.print("Encrypted: {x}\n", .{data});

    ksa(&s, &key);
    prga(&s, &data);

    std.debug.print("Decrypted: {s}", .{data});
}
