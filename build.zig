const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseFast });

    const lib_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    const no_vector_sbox = b.option(bool, "no-vector-sbox", "Force the scalar sbox/round implementation") orelse false;
    const c_flags: []const []const u8 = if (no_vector_sbox) &.{"-DHIAE_NO_VECTOR_SBOX=1"} else &.{};

    lib_mod.addCSourceFiles(.{
        .files = &.{
            "src/common.c",
            "src/hiae.c",
        },
        .flags = c_flags,
    });

    const lib = b.addLibrary(.{
        .name = "hiae",
        .root_module = lib_mod,
        .linkage = .static,
    });
    b.installArtifact(lib);

    b.installDirectory(.{
        .install_dir = .header,
        .install_subdir = "",
        .source_dir = b.path("src/include"),
    });

    const hiae_h = b.path("src/include/hiae.h");
    const hiae_c_mod = if (@hasDecl(std.Build, "addTranslateC")) c: {
        const translate_c = b.addTranslateC(.{
            .root_source_file = hiae_h,
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        translate_c.addIncludePath(b.path("src/include"));
        break :c translate_c.createModule();
    } else c: {
        const dep = b.dependency("translate_c", .{});
        const translate_c = b.lazyImport(@This(), "translate_c") orelse return;
        const translator: translate_c.Translator = .init(b, dep, .{
            .c_source_file = hiae_h,
            .target = target,
            .optimize = optimize,
            .default_init = true,
        });
        translator.addIncludePath(b.path("src/include"));
        break :c translator.mod;
    };

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/test/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "hiae", .module = hiae_c_mod },
        },
    });
    test_mod.linkLibrary(lib);

    const main_tests = b.addTest(.{
        .root_module = test_mod,
    });

    const run_main_tests = b.addRunArtifact(main_tests);
    const test_step = b.step("test", "Run library tests");
    test_step.dependOn(&run_main_tests.step);

    const bench_mod = b.createModule(.{
        .root_source_file = b.path("src/test/benchmark.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "hiae", .module = hiae_c_mod },
        },
    });
    bench_mod.linkLibrary(lib);

    const benchmark = b.addExecutable(.{
        .name = "benchmark",
        .root_module = bench_mod,
    });
    b.installArtifact(benchmark);
}
