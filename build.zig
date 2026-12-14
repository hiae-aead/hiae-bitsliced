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

    const with_benchmark = b.option(bool, "with-benchmark", "Compile benchmark") orelse false;
    const test_step = b.step("test", "Run library tests");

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
        const dep = (if (with_benchmark)
            b.dependency("translate_c", .{})
        else
            b.dependencyStep(test_step, "translate_c", .{})) orelse return;
        const translate_c = lazyImportTranslateC() orelse return;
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
    test_step.dependOn(&run_main_tests.step);

    if (with_benchmark) {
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
}

// Same as b.lazyImport(@This(), "translate_c"), except that it also works when
// this package is used as a dependency.
// Zig 0.18's lazyImport() returns the wrong build.zig in that case:
// https://codeberg.org/ziglang/zig/issues/37985
fn lazyImportTranslateC() ?type {
    const runner = @import("root");
    const deps = runner.dependencies;
    const own_deps = if (runner.root == @This()) deps.root_deps else for (@typeInfo(deps.packages).@"struct".decl_names) |name| {
        const pkg = @field(deps.packages, name);
        if (@hasDecl(pkg, "build_zig") and pkg.build_zig == @This()) break pkg.deps;
    } else unreachable;
    for (own_deps) |dep| {
        if (std.mem.eql(u8, dep[0], "translate_c")) {
            const pkg = @field(deps.packages, dep[1]);
            return if (@hasDecl(pkg, "build_zig")) pkg.build_zig else null;
        }
    }
    unreachable;
}
