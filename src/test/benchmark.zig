const hiae = @import("hiae");
const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const time = std.time;

const msg_len = 16384;
const iterations = 250000;

fn report(name: []const u8, start: Io.Clock.Timestamp, end: Io.Clock.Timestamp) void {
    const bits: f128 = comptime msg_len * iterations * 8;
    const elapsed_ns: f128 = @floatFromInt(start.durationTo(end).raw.nanoseconds);
    const elapsed_s = elapsed_ns / time.ns_per_s;
    const throughput: f64 = @floatCast(bits / (elapsed_s * 1000 * 1000));
    std.debug.print("{s}\t{d:10.2} Mb/s\n", .{ name, throughput });
}

fn bench_encrypt(io: Io) void {
    var key: [hiae.hiae_KEYBYTES]u8 = undefined;
    var nonce: [hiae.hiae_NPUBBYTES]u8 = undefined;
    var buf: [msg_len + hiae.hiae_ABYTES]u8 = undefined;

    io.random(&key);
    io.random(&nonce);
    io.random(&buf);

    const start = Io.Clock.Timestamp.now(io, .awake);
    for (0..iterations) |_| {
        _ = hiae.hiae_encrypt(&buf, &buf, msg_len, null, 0, &nonce, &key);
    }
    const end = Io.Clock.Timestamp.now(io, .awake);
    mem.doNotOptimizeAway(buf[0]);
    report("HiAE encrypt", start, end);
}

fn bench_decrypt(io: Io) void {
    var key: [hiae.hiae_KEYBYTES]u8 = undefined;
    var nonce: [hiae.hiae_NPUBBYTES]u8 = undefined;
    var buf: [msg_len + hiae.hiae_ABYTES]u8 = undefined;
    var msg: [msg_len]u8 = undefined;

    io.random(&key);
    io.random(&nonce);
    io.random(&msg);

    _ = hiae.hiae_encrypt(&buf, &msg, msg_len, null, 0, &nonce, &key);

    const start = Io.Clock.Timestamp.now(io, .awake);
    for (0..iterations) |_| {
        _ = hiae.hiae_decrypt(&msg, &buf, buf.len, null, 0, &nonce, &key);
    }
    const end = Io.Clock.Timestamp.now(io, .awake);
    mem.doNotOptimizeAway(msg[0]);
    report("HiAE decrypt", start, end);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    bench_encrypt(io);
    bench_decrypt(io);
}
