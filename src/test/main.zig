const hiae = @import("hiae");
const std = @import("std");
const testing = std.testing;

fn hx(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(100000);
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

const TestVector = struct {
    key: []const u8,
    nonce: []const u8,
    ad: []const u8,
    msg: []const u8,
    ct: []const u8,
    tag: []const u8,
};

const test_vectors = [_]TestVector{
    // Test Vector 1 - Empty plaintext, no AD
    .{
        .key = &hx("4b7a9c3ef8d2165a0b3e5f8c9d4a7b1e2c5f8a9d3b6e4c7f0a1d2e5b8c9f4a7d"),
        .nonce = &hx("a5b8c2d9e3f4a7b1c8d5e9f2a3b6c7d8"),
        .ad = &.{},
        .msg = &.{},
        .ct = &.{},
        .tag = &hx("a25049aa37deea054de461d10ce7840b"),
    },
    // Test Vector 2 - Single block plaintext, no AD
    .{
        .key = &hx("2f8e4d7c3b9a5e1f8d2c6b4a9f3e7d5c1b8a6f4e3d2c9b5a8f7e6d4c3b2a1f9e"),
        .nonce = &hx("7c3e9f5a1d8b4c6f2e9a5d7b3f8c1e4a"),
        .ad = &.{},
        .msg = &hx("55f00fcc339669aa55f00fcc339669aa"),
        .ct = &hx("af9bd1865daa6fc351652589abf70bff"),
        .tag = &hx("ed9e2edc8241c3184fc08972bd8e9952"),
    },
    // Test Vector 3 - Empty plaintext with AD
    .{
        .key = &hx("9f3e7d5c4b8a2f1e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e"),
        .nonce = &hx("3d8c7f2a5b9e4c1f8a6d3b7e5c2f9a4d"),
        .ad = &hx("394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eafc0d1e2f30415263748"),
        .msg = &.{},
        .ct = &.{},
        .tag = &hx("7e19c04f68f5af633bf67529cfb5e5f4"),
    },
    // Test Vector 4 - Rate-aligned plaintext (256 bytes)
    .{
        .key = &hx("6c8f2d5a9e3b7f4c1d8a5e9f3c7b2d6a4f8e1c9b5d3a7e2f4c8b6d9a1e5f3c7d"),
        .nonce = &hx("9a5c7e3f1b8d4a6c2e9f5b7d3a8c1e6f"),
        .ad = &.{},
        .msg = &@as([256]u8, @splat(0xff)),
        .ct = &hx("cf9f118ccc3ae98998ddaae1a5d1f9a1" ++
            "69e4ca3e732baf7178cdd9a353057166" ++
            "8fe403e77111eac3da34bf2f25719cea" ++
            "09445cc58197b1c6ac490626724e7372" ++
            "707cfb60cdba8262f0e33a1ef8adda1f" ++
            "2e390a80c58e5c055d9be9bbccdc06ad" ++
            "af74f1dcaa372204bf42e5e0e0ac5943" ++
            "7a353978298837023f79fac6daa1fe8f" ++
            "6bcaaaf060ae2e37ed7b7da0577a7643" ++
            "5f0403b8e277b6bc2ea99682f2d0d577" ++
            "77fec6d901e0d8fc7cf46bb97336812a" ++
            "2d8cfd39053993288cce2c077fce0c6c" ++
            "00e99cf919281b261acf86b058164f10" ++
            "1d9c24e8f40b4fa0ed60955eeeb4e33f" ++
            "f1087519c13db8e287199a7df7e94b0d" ++
            "368da9ccf3d2ecebfa46f860348f8e3c"),
        .tag = &hx("4f42c3042cba3973153673156309dd69"),
    },
    // Test Vector 5 - Rate + 1 byte plaintext
    .{
        .key = &hx("3e9d6c5b4a8f7e2d1c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d"),
        .nonce = &hx("6f2e8a5c9b3d7f1e4a8c5b9d3f7e2a6c"),
        .ad = &hx("6778899aabbccddeef00112233445566"),
        .msg = &(@as([256]u8, @bitCast(@as([16][16]u8, @splat(hx("cc339669aa55f00fcc339669aa55f00f"))))) ++ hx("cc")),
        .ct = &hx("522e4cd9b0881809d80e149bb4ed8b8a" ++
            "dd70b7257afca6c2bc38e4da11e290cf" ++
            "cabd9dd1d4ed8c514482f444f903e42e" ++
            "c21a7a605ee37f95a504ec667fabec40" ++
            "66eb4521cdaf9c4eb7b62d659ab0a936" ++
            "3b145f1120c1b2e589ab9cb893d01be0" ++
            "d22182fc7de4932f1e8652b50e4a0d48" ++
            "c49a8a1232b201e2e535cd95c15cf0ee" ++
            "389b75e372653579c72c4dd1906fd81c" ++
            "2b9fc2483fab8b4df5a09d59753b5bd4" ++
            "1334be2e5085e349b6e5aac0c555a0a8" ++
            "3e94eab974052131f8d451c9d85389a3" ++
            "6126f93464e6f93119c6b1bf15b4c0a9" ++
            "e6c9beb52e82c846c472f87c15ac49e9" ++
            "9d59248ba7e6b97ca04327769d6b8c1f" ++
            "751d95dba709fb335183c21476836ea1" ++
            "ab"),
        .tag = &hx("61bac11505dd8bbf55e7fbb7489de7b0"),
    },
    // Test Vector 6 - Rate - 1 byte plaintext
    .{
        .key = &hx("8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f"),
        .nonce = &hx("4d8b2f6a9c3e7f5d1b8a4c6e9f3d5b7a"),
        .ad = &.{},
        .msg = &@as([255]u8, @splat(0)),
        .ct = &hx("2ba49be54eb675efe446fd597721d4cd" ++
            "ca6e01f1a51728a859d8f206d13cdb08" ++
            "ba4f0fe78fbbd6885964ed54e9beceed" ++
            "1ff306642c4761e67efa7a2620e57128" ++
            "15b5e9f066b42e879cd62e7adc2821e5" ++
            "08311b88a6ee14bedcbac7ce339994c0" ++
            "09bbbadf9444748e4ab9a91acbbc7301" ++
            "742dab74aa1be6847ad8e9f08c170359" ++
            "b87e0ccd480812aaaf847aff03c2e858" ++
            "1c55848c2b50f6c6608540fe82627a2c" ++
            "0f5ee37fbe9cdeab5f6c9799702bd303" ++
            "2bf733e2108d03247cd20edaa2c322e5" ++
            "bf086bfecc4ac97b61096f016c57d5d0" ++
            "1c24d398cefd5ae8131c1f51f172ce9c" ++
            "6d3b8395d396dcbd70b4af790018796b" ++
            "31f0b0ad6198f86e5e1f26e9258492"),
        .tag = &hx("221dd1b69afb4e0c149e0a058e471a4a"),
    },
    // Test Vector 7 - Medium plaintext with AD
    .{
        .key = &hx("5d9c3b7a8f2e6d4c1b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d7c"),
        .nonce = &hx("8c5a7d3f9b1e6c4a2f8d5b9e3c7a1f6d"),
        .ad = &hx("95a6b7c8d9eafb0c1d2e3f5061728394" ++
            "a5b6c7d8e9fa0b1c2d3e4f60718293a4" ++
            "b5c6d7e8f90a1b2c3d4e5f708192a3b4" ++
            "c5d6e7f8091a2b3c4d5e6f8091a2b3c4"),
        .msg = &hx("32e14453e7a776781d4c4e2c3b23bca2" ++
            "441ee4213bc3df25021b5106c22c98e8" ++
            "a7b310142252c8dcff70a91d55cdc910" ++
            "3c1eccd9b5309ef21793a664e0d4b63c" ++
            "83530dcd1a6ad0feda6ff19153e9ee62" ++
            "0325c1cb979d7b32e54f41da3af1c169" ++
            "a24c47c1f6673e115f0cb73e8c507f15" ++
            "eedf155261962f2d175c9ba3832f4933" ++
            "fb330d28ad6aae787f12788706f45c92" ++
            "e72aea146959d2d4fa01869f7d072a7b" ++
            "f43b2e75265e1a000dde451b64658919" ++
            "e93143d2781955fb4ca2a38076ac9eb4" ++
            "9adc2b92b05f0ec7"),
        .ct = &hx("1d8d56867870574d1c4ac114620c6a2a" ++
            "bb44680fe321dd116601e2c92540f85a" ++
            "11c41dcac9814397b8f37b812cd52c93" ++
            "2db6ecbaa247c3e14f228bd792334570" ++
            "2fc43ad1eb1b8086e2c3c57bb602971c" ++
            "29772a35dfb1c45c66f81633e67fdc8d" ++
            "8005457ddbe4179312abab981049eb0a" ++
            "0a555b9fa01378878d7349111e2446fd" ++
            "e89ce64022d032cbf0cf2672e00d7999" ++
            "ed8b631c1b9bee547cbe464673464a4b" ++
            "80e8f72ad2b91a40fdcee5357980c090" ++
            "b34ab5e732e2a7df7613131ee42e42ec" ++
            "6ae9b05ac5683ebe"),
        .tag = &hx("e93686b266c481196d44536eb51b5f2d"),
    },
    // Test Vector 8 - Single byte plaintext
    .{
        .key = &hx("7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a"),
        .nonce = &hx("2e7c9f5d3b8a4c6f1e9b5d7a3f8c2e4a"),
        .ad = &.{},
        .msg = &hx("ff"),
        .ct = &hx("21"),
        .tag = &hx("3cf9020bd1cc59cc5f2f6ce19f7cbf68"),
    },
    // Test Vector 9 - Two blocks plaintext
    .{
        .key = &hx("4c8b7a9f3e5d2c6b1a8f9e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b"),
        .nonce = &hx("7e3c9a5f1d8b4e6c2a9f5d7b3e8c1a4f"),
        .ad = &hx("c3d4e5f60718293a4b5c6d7e8fa0b1c2" ++
            "d3e4f5061728394a5b6c7d8e9fb0c1d2" ++
            "e3f405162738495a6b7c8d9eafc0d1e2"),
        .msg = &hx("aa55f00fcc339669aa55f00fcc339669aa55f00fcc339669aa55f00fcc339669"),
        .ct = &hx("c2e199ac8c23ce6e3778e7fd0b4f8f752badd4b67be0cdc3f6c98ae5f6fb0d25"),
        .tag = &hx("7aea3fbce699ceb1d0737e0483217745"),
    },
    // Test Vector 10 - All zeros plaintext
    .{
        .key = &hx("9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d"),
        .nonce = &hx("5f9d3b7e2c8a4f6d1b9e5c7a3d8f2b6e"),
        .ad = &hx("daebfc0d1e2f405162738495a6b7c8d9"),
        .msg = &@as([128]u8, @splat(0)),
        .ct = &hx("fc7f1142f681399099c5008980e73420" ++
            "65b4e62a9b9cb301bdf441d3282b6aa9" ++
            "3bd7cd735ef77755b4109f86b7c09083" ++
            "8e7b05f08ef4947946155a03ff483095" ++
            "152ef3dec8bdddae3990d00d41d5ee6c" ++
            "90dcf65dbed4b7ebbe9bb4ef096e1238" ++
            "d388bf15faacdb7a68be19dddc8a5b74" ++
            "216f4442bfa32d1dfccdc9c4020baec9"),
        .tag = &hx("ad0b841c3d145a6ee86dc7b67338f113"),
    },
    // Test Vector 11 - Partial-block AD (padding demonstration)
    .{
        .key = &hx("1122334455667788112233445566778811223344556677881122334455667788"),
        .nonce = &hx("aabbccddeeff0011aabbccddeeff0011"),
        .ad = &hx("0102030405060708090a0b0c0d"),
        .msg = &hx("48656c6c6f576f726c64"),
        .ct = &hx("1fb0e0348c6a3a917133"),
        .tag = &hx("7d292173b55ba02dae56ac1224b7e775"),
    },
};

test "draft test vectors" {
    inline for (test_vectors, 1..) |tv, tv_index| {
        var ct_buf: [512]u8 = undefined;
        var msg_buf: [512]u8 = undefined;
        var tag: [16]u8 = undefined;

        const msg_ptr = if (tv.msg.len > 0) tv.msg.ptr else null;
        const ad_ptr = if (tv.ad.len > 0) tv.ad.ptr else null;
        const ct = ct_buf[0..tv.msg.len];
        var ret = hiae.hiae_encrypt_detached(ct.ptr, &tag, msg_ptr, tv.msg.len, ad_ptr, tv.ad.len, tv.nonce.ptr, tv.key.ptr);
        testing.expectEqual(0, ret) catch |err| {
            std.debug.print("test vector {d}: encrypt failed\n", .{tv_index});
            return err;
        };
        testing.expectEqualSlices(u8, tv.ct, ct) catch |err| {
            std.debug.print("test vector {d}: ciphertext mismatch\n", .{tv_index});
            return err;
        };
        testing.expectEqualSlices(u8, tv.tag, &tag) catch |err| {
            std.debug.print("test vector {d}: tag mismatch\n", .{tv_index});
            return err;
        };

        const msg = msg_buf[0..tv.msg.len];
        ret = hiae.hiae_decrypt_detached(msg.ptr, ct.ptr, ct.len, tv.tag.ptr, ad_ptr, tv.ad.len, tv.nonce.ptr, tv.key.ptr);
        testing.expectEqual(0, ret) catch |err| {
            std.debug.print("test vector {d}: decrypt failed\n", .{tv_index});
            return err;
        };
        testing.expectEqualSlices(u8, tv.msg, msg) catch |err| {
            std.debug.print("test vector {d}: plaintext mismatch\n", .{tv_index});
            return err;
        };

        var bad_tag: [16]u8 = tv.tag[0..16].*;
        bad_tag[0] ^= 1;
        ret = hiae.hiae_decrypt_detached(msg.ptr, ct.ptr, ct.len, &bad_tag, ad_ptr, tv.ad.len, tv.nonce.ptr, tv.key.ptr);
        testing.expect(ret != 0) catch |err| {
            std.debug.print("test vector {d}: forged tag accepted\n", .{tv_index});
            return err;
        };
    }
}

test "round trips across message and ad lengths" {
    var msg: [200]u8 = undefined;
    var ad: [100]u8 = undefined;
    var nonce: [hiae.hiae_NPUBBYTES]u8 = undefined;
    var key: [hiae.hiae_KEYBYTES]u8 = undefined;
    var ct: [msg.len + hiae.hiae_ABYTES]u8 = undefined;
    var msg2: [msg.len]u8 = undefined;

    for (&msg, 0..) |*x, i| x.* = @truncate(i);
    for (&ad, 0..) |*x, i| x.* = @truncate(1 + i);
    for (&nonce, 0..) |*x, i| x.* = @truncate(2 + i);
    for (&key, 0..) |*x, i| x.* = @truncate(3 + i);

    var mlen: usize = 0;
    while (mlen <= msg.len) : (mlen += 7) {
        var adlen: usize = 0;
        while (adlen <= ad.len) : (adlen += 13) {
            var ret = hiae.hiae_encrypt(&ct, &msg, mlen, &ad, adlen, &nonce, &key);
            try testing.expectEqual(0, ret);
            ret = hiae.hiae_decrypt(&msg2, &ct, mlen + hiae.hiae_ABYTES, &ad, adlen, &nonce, &key);
            try testing.expectEqual(0, ret);
            try testing.expectEqualSlices(u8, msg[0..mlen], msg2[0..mlen]);

            if (mlen + adlen > 0) {
                var tampered: [ct.len]u8 = ct;
                tampered[(mlen + adlen) % (mlen + hiae.hiae_ABYTES)] ^= 0x40;
                ret = hiae.hiae_decrypt(&msg2, &tampered, mlen + hiae.hiae_ABYTES, &ad, adlen, &nonce, &key);
                try testing.expect(ret != 0);
            }
        }
    }
}

test "all message lengths around wave boundaries" {
    var msg: [130]u8 = undefined;
    var nonce: [hiae.hiae_NPUBBYTES]u8 = undefined;
    var key: [hiae.hiae_KEYBYTES]u8 = undefined;
    var ct: [msg.len + hiae.hiae_ABYTES]u8 = undefined;
    var msg2: [msg.len]u8 = undefined;

    for (&msg, 0..) |*x, i| x.* = @truncate(i *% 37);
    for (&nonce, 0..) |*x, i| x.* = @truncate(5 + i);
    for (&key, 0..) |*x, i| x.* = @truncate(7 + i);

    for (0..msg.len + 1) |mlen| {
        var ret = hiae.hiae_encrypt(&ct, &msg, mlen, null, 0, &nonce, &key);
        try testing.expectEqual(0, ret);
        ret = hiae.hiae_decrypt(&msg2, &ct, mlen + hiae.hiae_ABYTES, null, 0, &nonce, &key);
        try testing.expectEqual(0, ret);
        try testing.expectEqualSlices(u8, msg[0..mlen], msg2[0..mlen]);
    }
}

test "in-place encryption and decryption at every length" {
    // Exact overlap (c == m) is the in-place contract and must hold for every message
    // length.
    // Sweeping past three wave boundaries exercises the bulk path together with all
    // three tail widths (1, 2 and 3 blocks) in both directions.
    var msg: [160]u8 = undefined;
    var ad: [40]u8 = undefined;
    var nonce: [hiae.hiae_NPUBBYTES]u8 = undefined;
    var key: [hiae.hiae_KEYBYTES]u8 = undefined;

    for (&msg, 0..) |*x, i| x.* = @truncate(i *% 53);
    for (&ad, 0..) |*x, i| x.* = @truncate(1 + i);
    for (&nonce, 0..) |*x, i| x.* = @truncate(2 + i);
    for (&key, 0..) |*x, i| x.* = @truncate(3 + i);

    for (0..msg.len + 1) |mlen| {
        const adlen = mlen % (ad.len + 1);
        var expected_ct: [msg.len + hiae.hiae_ABYTES]u8 = undefined;
        var buf: [msg.len + hiae.hiae_ABYTES]u8 = undefined;

        var ret = hiae.hiae_encrypt(&expected_ct, &msg, mlen, &ad, adlen, &nonce, &key);
        try testing.expectEqual(0, ret);

        @memcpy(buf[0..mlen], msg[0..mlen]);
        ret = hiae.hiae_encrypt(&buf, &buf, mlen, &ad, adlen, &nonce, &key);
        try testing.expectEqual(0, ret);
        try testing.expectEqualSlices(u8, expected_ct[0 .. mlen + hiae.hiae_ABYTES], buf[0 .. mlen + hiae.hiae_ABYTES]);

        ret = hiae.hiae_decrypt(&buf, &buf, mlen + hiae.hiae_ABYTES, &ad, adlen, &nonce, &key);
        try testing.expectEqual(0, ret);
        try testing.expectEqualSlices(u8, msg[0..mlen], buf[0..mlen]);
    }
}

test "mac mode matches encryption of an empty message" {
    var data: [77]u8 = undefined;
    var nonce: [hiae.hiae_NPUBBYTES]u8 = undefined;
    var key: [hiae.hiae_KEYBYTES]u8 = undefined;
    var mac: [16]u8 = undefined;
    var expected_mac: [16]u8 = undefined;

    for (&data, 0..) |*x, i| x.* = @truncate(i);
    for (&nonce, 0..) |*x, i| x.* = @truncate(2 + i);
    for (&key, 0..) |*x, i| x.* = @truncate(3 + i);

    var ret = hiae.hiae_encrypt_detached(null, &expected_mac, null, 0, &data, data.len, &nonce, &key);
    try testing.expectEqual(0, ret);
    ret = hiae.hiae_mac(&mac, &data, data.len, &nonce, &key);
    try testing.expectEqual(0, ret);
    try testing.expectEqualSlices(u8, &expected_mac, &mac);
}

test "stream mode matches encryption of zeros" {
    var nonce: [hiae.hiae_NPUBBYTES]u8 = undefined;
    var key: [hiae.hiae_KEYBYTES]u8 = undefined;
    const zeros: [123]u8 = @splat(0);
    var expected: [zeros.len + hiae.hiae_ABYTES]u8 = undefined;
    var stream: [zeros.len]u8 = undefined;

    for (&nonce, 0..) |*x, i| x.* = @truncate(2 + i);
    for (&key, 0..) |*x, i| x.* = @truncate(3 + i);

    var ret = hiae.hiae_encrypt(&expected, &zeros, zeros.len, null, 0, &nonce, &key);
    try testing.expectEqual(0, ret);
    ret = hiae.hiae_stream(&stream, stream.len, &nonce, &key);
    try testing.expectEqual(0, ret);
    try testing.expectEqualSlices(u8, expected[0..zeros.len], &stream);
}
