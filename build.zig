const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{
        .default_target = .{
            .cpu_arch = .x86_64,
            .os_tag = .windows,
        },
    });

    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSmall });

    // Build the Agent DLL
    const lib = b.addLibrary(.{
        .name = "OnedriveUpdate",
        .root_module = b.createModule(.{
            .root_source_file = b.path("agent.zig"),
            .target = target,
            .optimize = optimize,
        }),
        .linkage = .dynamic,
    });
    lib.root_module.addAssemblyFile(b.path("src/core/syscall_stub.S"));
    lib.root_module.strip = true;

    const install_lib = b.addInstallArtifact(lib, .{});
    b.getInstallStep().dependOn(&install_lib.step);

    // Build the Injection Test
    const exe = b.addExecutable(.{
        .name = "notepad_injection",
        .root_module = b.createModule(.{
            .root_source_file = b.path("notepad_injection.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    exe.root_module.addAssemblyFile(b.path("src/core/syscall_stub.S"));
    exe.root_module.strip = true;

    const install_exe = b.addInstallArtifact(exe, .{});
    b.getInstallStep().dependOn(&install_exe.step);

    // Test the Agent DLL via PowerShell
    const test_agent = b.step("check-agent", "Test the OnedriveUpdate.dll using test.ps1");
    const run_test_ps1 = b.addSystemCommand(&.{ "powershell.exe", "-ExecutionPolicy", "Bypass", "-File", "test.ps1" });
    run_test_ps1.step.dependOn(&install_lib.step);
    test_agent.dependOn(&run_test_ps1.step);

    // Optional Unit Tests
    const unit_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);
}
