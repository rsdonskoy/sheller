// x86 capture-route e2e over the wow64 transition seed: the blob resolves
// NtQueryInformationProcess and NtTerminateProcess from the captured
// world's real SysWOW64 ntdll (PEB32/Ldr walk + export-directory parse)
// and calls them through the REAL wow64 stubs - the dispatch rides the
// seeded int-2E stub page, not a raw int. A converged run proves both
// seeded dispatch shapes' landing: the query answers through the engine's
// int-2E builtin and the terminate stops the run deterministically.
// Without the seed this blob dies on the wow64 gate page.

#include "capture_detail.h"
#include "wrapper.h"

#include "imports.h"
#include "loader.h"

#include <sheller/capture.h>
#include <sheller/peloader.h>
#include <sheller/syscallrun.h>

#include <windows.h>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <vector>

namespace fs = std::filesystem;

namespace {

std::vector<std::uint8_t> read_bytes(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// Two full legs: the run loop charges each planned leg against the budget,
// so the mid-leg int-2E stop of the query needs one leg and the terminate
// leg needs a second (the terminate break precedes the budget line).
constexpr std::uint64_t kBudgetInstructions = 2000000;

} // namespace

TEST(CaptureX86ServiceStubE2E, QueryThroughRealStubAnswersAndTerminates)
{
    auto blob = read_bytes(SHELLER_QIP_X86_BIN);
    ASSERT_FALSE(blob.empty());

    const auto dir = fs::temp_directory_path() / "sheller_capture_x86_svc";
    fs::create_directories(dir);
    const auto pe_path = dir / "qip_stub_capture.exe";
    const auto snap_path = dir / "qip_stub.snap";

    const auto wrapped = sheller::capture::wrap_blob(sheller::capture::WrapArch::kX86, blob);
    ASSERT_TRUE(wrapped.has_value());
    {
        std::ofstream out(pe_path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(wrapped->data()),
                  static_cast<std::streamsize>(wrapped->size()));
    }

    sheller::capture::Options options{.sample_path = pe_path, .output_path = snap_path};
    const auto result = sheller::capture::detail::run_impl(options);
    ASSERT_EQ(result.status, sheller::capture::Status::kOk) << result.detail;

    const auto snapshot = read_bytes(snap_path);
    ASSERT_FALSE(snapshot.empty());

    sheller::engine::SyscallRunOptions run_options;
    run_options.max_instructions = kBudgetInstructions;
    run_options.timeout_ms = 60000;
    const auto stats = sheller::engine::run_snapshot_syscalls(snap_path, run_options);
    if (!stats.has_value()) {
        std::printf("svc-stub run error=%d ucode=%u blocks=%llu\n",
                    static_cast<int>(stats.error().error), stats.error().unicorn_code,
                    static_cast<unsigned long long>(stats.error().stats.blocks));
    }
    ASSERT_TRUE(stats.has_value());
    // converged past the gate: the terminate answered, no unhandled
    // wow64-gate crash along the way
    EXPECT_TRUE(stats->terminated);
    EXPECT_EQ(stats->exit_code, 0x1234U);
    // the query and the terminate both went through real stubs
    EXPECT_GE(stats->syscalls, 2U);
}

TEST(CaptureX86ServiceStubE2E, DeterministicAcrossRuns)
{
    auto blob = read_bytes(SHELLER_QIP_X86_BIN);
    ASSERT_FALSE(blob.empty());

    const auto dir = fs::temp_directory_path() / "sheller_capture_x86_svc_det";
    fs::create_directories(dir);
    const auto pe_path = dir / "qip_stub_capture.exe";
    const auto wrapped = sheller::capture::wrap_blob(sheller::capture::WrapArch::kX86, blob);
    ASSERT_TRUE(wrapped.has_value());
    {
        std::ofstream out(pe_path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(wrapped->data()),
                  static_cast<std::streamsize>(wrapped->size()));
    }

    const auto run = [&]() -> sheller::engine::SyscallRunStats {
        const auto snap_path = dir / "det.snap";
        sheller::capture::Options options{.sample_path = pe_path, .output_path = snap_path};
        const auto result = sheller::capture::detail::run_impl(options);
        EXPECT_EQ(result.status, sheller::capture::Status::kOk) << result.detail;
        if (result.status != sheller::capture::Status::kOk) {
            return {};
        }
        sheller::engine::SyscallRunOptions run_options;
        run_options.max_instructions = kBudgetInstructions;
        run_options.timeout_ms = 60000;
        const auto stats = sheller::engine::run_snapshot_syscalls(snap_path, run_options);
        return stats.has_value() ? *stats : sheller::engine::SyscallRunStats{};
    };
    const auto first = run();
    const auto second = run();
    EXPECT_TRUE(first.terminated);
    EXPECT_TRUE(second.terminated);
    EXPECT_EQ(first.exit_code, second.exit_code);
    EXPECT_EQ(first.exit_code, 0x1234U);
    EXPECT_EQ(first.syscalls, second.syscalls);
}
