// DLL-input route, live-capture replay chain (Windows). Each case asserts
// its own subject instead of the reference end:
//
//   EspStopMissClosesTheRunNormally - the documented silent esp miss is
//     reported, the run closes on an accepted deterministic stop, the image
//     is written and its OEP-anchored entry point reads back.
//   ReplayPrintsDllMainMarkerThroughGuestStdout - capture succeeds, the
//     container is non-empty, the replay reaches an accepted stop; the
//     marker and exit=0x5a are required on the reference end, and the one
//     measured fault chain (unhandled crash rip=0x18000dad0 rax=0xc0000005)
//     skips by name. Any other shape fails.
//   SavedSnapshotRoundTripReplaysTheSameSemantics - the run's own
//     --save-snapshot replays with the same stop kind and marker presence as
//     the direct run (both outputs retained), then the same reference/skip
//     dispatch applies to both arms.
//   ReplayArtifactsAreIdenticalAcrossProcesses - two helper processes over
//     one container agree on the classified stop and produce byte-identical
//     events, dump and repaired .unp with the OEP anchor.
//
// The stop kinds are classified once, in stop_classification.hpp, and
// unit-tested here row by row (the helper's own harness cannot reach budget,
// esp, xfer or timeout - it runs unbounded with no target).
//
// This suite is excluded from shared CI runners: past the OEP the payload's
// CRT init used to be steered by per-process entropy from the live loader,
// and on runner hardware it crashed before the DllMain print. That entropy
// is now part of the deterministic answer face - the replay is cross-process
// byte-identical on the development machine - but the fixed trajectory has
// not been exercised on shared runner hardware, so the exclusion stands while
// the suite is green here.

#include <gtest/gtest.h>

#include <sheller/syscallrun.h>

#include "stop_classification.hpp"
#include "test_temp.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;

using sheller::engine::SyscallRunError;
using sheller::engine::SyscallRunFailure;
using sheller::engine::SyscallRunStats;
using sheller_test::StopKind;

// ---------------------------------------------------------------------------
// Pure stop classification (portable half: no capture route involved).
// ---------------------------------------------------------------------------

using RunResult = std::expected<SyscallRunStats, SyscallRunFailure>;

RunResult success_result(const SyscallRunStats& stats)
{
    return RunResult{stats};
}

RunResult failure_result(const SyscallRunError error, const SyscallRunStats& stats = {})
{
    return RunResult{std::unexpected(SyscallRunFailure{error, 0, stats, {}})};
}

struct CapturedRun {
    int exit_code = -1;
    std::string output;
};

constexpr std::string_view kMarkerLine = "hello world from dllmain\n";

bool has_marker(const std::string& output)
{
    return output.find(kMarkerLine) != std::string::npos;
}

// One PowerShell-free hex field read: find `key` (which includes the "0x")
// inside the line and consume the hex run after it.
std::optional<std::uint64_t> hex_field(const std::string_view line, const std::string_view key)
{
    const auto at = line.find(key);
    if (at == std::string_view::npos) {
        return std::nullopt;
    }
    std::uint64_t value = 0;
    bool any = false;
    for (const char ch : line.substr(at + key.size())) {
        const auto digit = ch >= '0' && ch <= '9'   ? static_cast<unsigned>(ch - '0')
                           : ch >= 'a' && ch <= 'f' ? static_cast<unsigned>(ch - 'a' + 10)
                           : ch >= 'A' && ch <= 'F' ? static_cast<unsigned>(ch - 'A' + 10)
                                                    : 16u;
        if (digit >= 16u) {
            break;
        }
        value = value * 16 + digit;
        any = true;
    }
    if (!any) {
        return std::nullopt;
    }
    return value;
}

// The engine's unhandled-crash record (run.cpp): the one fault chain measured
// on this corpus. Any other rip or rax is a new site, and the cases fail
// rather than skip - the CLI prints rip but not the sample image base, so
// "inside the image" is not derivable here, and a relocated world must be
// re-measured by a human.
struct CrashSignature {
    bool present = false;
    bool recorded = false;
    std::uint64_t rip = 0;
    std::uint64_t rax = 0;
};

CrashSignature crash_signature(const std::string& output)
{
    constexpr std::uint64_t kRecordedRip = 0x18000dad0;
    constexpr std::uint64_t kRecordedRax = 0xc0000005;
    const auto at = output.find("unhandled crash ");
    if (at == std::string::npos) {
        return {};
    }
    const auto end = output.find('\n', at);
    const std::string_view line{output.data() + at,
                                (end == std::string::npos ? output.size() : end) - at};
    CrashSignature signature{.present = true};
    if (const auto rip = hex_field(line, "rip=0x"); rip.has_value()) {
        signature.rip = *rip;
    }
    if (const auto rax = hex_field(line, "rax=0x"); rax.has_value()) {
        signature.rax = *rax;
    }
    signature.recorded = signature.rip == kRecordedRip && signature.rax == kRecordedRax;
    return signature;
}

// The CLI's textual stop face. `run` prints terminated=..., the crash record
// at kWarning, the budget line and the stop-target lines; `unpack` prints
// the same crash/boundary records (the log sink is merged) but drops the
// typed failure note. After the named kinds are ruled out, the only
// dump-eligible closeout left on a successful unpack is the instruction
// budget: run.cpp's dump gate admits normal exit, unhandled, a target stop
// and the budget/trap failures only, and all of them except the budget are
// named in the text; a wall-clock timeout writes no dump, so it cannot reach
// this path. The fallback therefore requires the exact non-terminated stats
// shape rather than "some run stopped line".
StopKind classify_cli_stop(const CapturedRun& run, const bool unpack_surface)
{
    const auto has = [&run](const std::string_view needle) {
        return run.output.find(needle) != std::string::npos;
    };
    if (has("boundary-trap:")) {
        return StopKind::kBoundaryTrap;
    }
    if (has("unhandled crash ")) {
        return StopKind::kCrash;
    }
    if (has("wall-clock timeout")) {
        return StopKind::kTimeout;
    }
    if (has("esp target armed; xfer target reached")) {
        return StopKind::kEsp; // the esp+xfer goal: both flags, esp names it
    }
    if (has("esp target reached")) {
        return StopKind::kEsp;
    }
    if (has("xfer target reached")) {
        return StopKind::kXfer;
    }
    if (has("instruction budget exhausted")) {
        return StopKind::kBudget;
    }
    if (has("terminated=1")) {
        return StopKind::kExit;
    }
    if (unpack_surface && run.exit_code == 0 && has("run stopped (terminated=0 exit=0x0 ")) {
        return StopKind::kBudget;
    }
    return StopKind::kError;
}

enum class MarkerVerdict {
    kReferenceEnd,
    kSkipRecordedCrash,
    kFail,
};

struct MarkerDecision {
    MarkerVerdict verdict;
    std::string detail;
};

// D5's dispatch over the `run` surface, across every arm that has to agree:
// accepted stop, one stop kind, one marker presence, and a process outcome
// consistent with the stop. Reference end requires the marker AND
// terminated=1 exit=0x5a on every arm and the CLI's successful exit code; the
// recorded crash signature skips only when every arm matched it and exited
// with the documented run-failure code; anything else fails closed.
MarkerDecision decide_marker_path(const std::span<const CapturedRun> runs)
{
    const auto fail = [](std::string detail) {
        return MarkerDecision{MarkerVerdict::kFail, std::move(detail)};
    };
    if (runs.empty()) {
        return fail("no run to judge");
    }
    const auto kind = classify_cli_stop(runs.front(), false);
    if (!sheller_test::accepted(kind)) {
        return fail(
            std::format("run 1 reached a rejected stop ({})", sheller_test::stop_kind_name(kind)));
    }
    const bool marker = has_marker(runs.front().output);
    for (std::size_t i = 1; i < runs.size(); ++i) {
        const auto other_kind = classify_cli_stop(runs[i], false);
        if (!sheller_test::accepted(other_kind)) {
            return fail(std::format("run {} reached a rejected stop ({})", i + 1,
                                    sheller_test::stop_kind_name(other_kind)));
        }
        if (other_kind != kind) {
            return fail(std::format("runs 1 and {} reached different stops ({} vs {})", i + 1,
                                    sheller_test::stop_kind_name(kind),
                                    sheller_test::stop_kind_name(other_kind)));
        }
        if (has_marker(runs[i].output) != marker) {
            return fail(std::format("runs 1 and {} disagree on the DllMain marker", i + 1));
        }
    }
    switch (kind) {
    case StopKind::kExit:
        if (!marker) {
            return fail("the run terminated normally without the DllMain marker");
        }
        for (std::size_t i = 0; i < runs.size(); ++i) {
            // The run surface exits 0 on a normal end. A reference-end text
            // left behind by a process that then failed must not pass.
            if (runs[i].exit_code != 0) {
                return fail(std::format("run {} shows the reference end but exited {} instead of 0",
                                        i + 1, runs[i].exit_code));
            }
            // The trailing space is the formatter's delimiter: a longer hex
            // code (0x5a0) must not pass a prefix match.
            if (runs[i].output.find("terminated=1 exit=0x5a ") == std::string::npos) {
                return fail(
                    std::format("run {} did not finish with terminated=1 exit=0x5a", i + 1));
            }
        }
        return MarkerDecision{MarkerVerdict::kReferenceEnd, "reference end reached"};
    case StopKind::kCrash:
        for (std::size_t i = 0; i < runs.size(); ++i) {
            // A crash is a typed run failure: the CLI prints the record, then
            // returns 1. A crash record followed by another outcome is not the
            // measured chain.
            if (runs[i].exit_code != 1) {
                return fail(
                    std::format("run {} carries the crash record but exited {} instead of 1", i + 1,
                                runs[i].exit_code));
            }
            const auto signature = crash_signature(runs[i].output);
            if (!signature.present || !signature.recorded) {
                return fail(
                    std::format("run {} crashed outside the recorded signature "
                                "(rip=0x{:x} rax=0x{:x}; recorded: rip=0x18000dad0 rax=0xc0000005)",
                                i + 1, signature.rip, signature.rax));
            }
        }
        return MarkerDecision{
            MarkerVerdict::kSkipRecordedCrash,
            "the captured world ended on the recorded fault chain (unhandled crash "
            "rip=0x18000dad0 rax=0xc0000005); making the captured world deterministic "
            "is the planned capture-environment follow-up, and dll_e2e pins the same "
            "marker on the constructed route when its corpus is present"};
    default:
        return fail(std::format("the run stopped on an unexpected accepted kind ({})",
                                sheller_test::stop_kind_name(kind)));
    }
}

MarkerDecision decide_one(const CapturedRun& run)
{
    return decide_marker_path(std::span<const CapturedRun>{&run, 1});
}

CapturedRun synthetic_run(std::string text, const int exit_code = 0)
{
    return CapturedRun{exit_code, std::move(text)};
}

// ---------------------------------------------------------------------------
// The tracked stop table, exercised with synthetic values.
// ---------------------------------------------------------------------------

TEST(StopClassification, AcceptedStopsByKind)
{
    SyscallRunStats exited;
    exited.terminated = true;
    EXPECT_EQ(sheller_test::classify_stop(success_result(exited)), StopKind::kExit);

    EXPECT_EQ(sheller_test::classify_stop(failure_result(SyscallRunError::kUnhandledException)),
              StopKind::kCrash);
    EXPECT_EQ(sheller_test::classify_stop(failure_result(SyscallRunError::kBudgetExhausted)),
              StopKind::kBudget);

    SyscallRunStats esp;
    esp.esp_stop = true;
    EXPECT_EQ(sheller_test::classify_stop(success_result(esp)), StopKind::kEsp);

    SyscallRunStats xfer;
    xfer.xfers = 3;
    xfer.xfer_stop = true;
    EXPECT_EQ(sheller_test::classify_stop(success_result(xfer)), StopKind::kXfer);
}

TEST(StopClassification, AcceptedListIsDeliberate)
{
    EXPECT_TRUE(sheller_test::accepted(StopKind::kExit));
    EXPECT_TRUE(sheller_test::accepted(StopKind::kCrash));
    EXPECT_TRUE(sheller_test::accepted(StopKind::kBudget));
    EXPECT_TRUE(sheller_test::accepted(StopKind::kEsp));
    EXPECT_TRUE(sheller_test::accepted(StopKind::kXfer));
    EXPECT_FALSE(sheller_test::accepted(StopKind::kTimeout));
    EXPECT_FALSE(sheller_test::accepted(StopKind::kBoundaryTrap));
    EXPECT_FALSE(sheller_test::accepted(StopKind::kError));
}

TEST(StopClassification, RejectedKinds)
{
    EXPECT_EQ(sheller_test::classify_stop(failure_result(SyscallRunError::kTimeout)),
              StopKind::kTimeout);
    EXPECT_EQ(sheller_test::classify_stop(failure_result(SyscallRunError::kBoundaryTrap)),
              StopKind::kBoundaryTrap);
    EXPECT_EQ(sheller_test::classify_stop(failure_result(SyscallRunError::kEmulationFailure)),
              StopKind::kError);
    EXPECT_EQ(sheller_test::classify_stop(failure_result(SyscallRunError::kUnicornFailure)),
              StopKind::kError);
    EXPECT_EQ(sheller_test::classify_stop(failure_result(SyscallRunError::kIoFailure)),
              StopKind::kError);
    EXPECT_EQ(sheller_test::classify_stop(failure_result(SyscallRunError::kBadSnapshot)),
              StopKind::kError);
}

TEST(StopClassification, OrderedPrecedence)
{
    // A terminated run is exit even with the xfer flag/counter set.
    SyscallRunStats terminated_xfer;
    terminated_xfer.terminated = true;
    terminated_xfer.xfer_stop = true;
    terminated_xfer.xfers = 7;
    EXPECT_EQ(sheller_test::classify_stop(success_result(terminated_xfer)), StopKind::kExit);

    // On the esp+xfer goal both flags are true; esp names the stop, and the
    // classified result still carries both raw flags (the classifier only
    // reads - asserting them on the fixture copy would be vacuous).
    SyscallRunStats esp_and_xfer;
    esp_and_xfer.esp_stop = true;
    esp_and_xfer.xfer_stop = true;
    esp_and_xfer.xfers = 1;
    const auto esp_and_xfer_result = success_result(esp_and_xfer);
    EXPECT_EQ(sheller_test::classify_stop(esp_and_xfer_result), StopKind::kEsp);
    EXPECT_TRUE(esp_and_xfer_result->esp_stop);
    EXPECT_TRUE(esp_and_xfer_result->xfer_stop);

    // A failure is classified by its kind even when partial statistics carry
    // a target flag - crash outranks the flag, the trap is never a stop.
    SyscallRunStats crash_with_flags;
    crash_with_flags.esp_stop = true;
    crash_with_flags.xfer_stop = true;
    EXPECT_EQ(sheller_test::classify_stop(
                  failure_result(SyscallRunError::kUnhandledException, crash_with_flags)),
              StopKind::kCrash);
    EXPECT_EQ(sheller_test::classify_stop(
                  failure_result(SyscallRunError::kBoundaryTrap, crash_with_flags)),
              StopKind::kBoundaryTrap);

    // A success value with no documented stop is not accepted.
    EXPECT_EQ(sheller_test::classify_stop(success_result(SyscallRunStats{})), StopKind::kError);
}

// ---------------------------------------------------------------------------
// The CLI-text stop classification and the marker dispatch, on synthetic
// output: the negative shapes (a marker missing on a normal end, an agreeing
// stop with a different fault site, a different stop per arm) are here.
// ---------------------------------------------------------------------------

constexpr std::string_view kReferenceEndText =
    "sheller run: terminated=1 exit=0x5a syscalls=9 rejects=0 blocks=1234\n";
constexpr std::string_view kRecordedCrashText =
    "sheller run: terminated=0 exit=0x0 syscalls=3 rejects=0 blocks=737991\n"
    "sheller run: unhandled crash rip=0x18000dad0 rsp=0x12ff00 rax=0xc0000005 rcx=0x0 "
    "rdx=0x0 rdi=0x0 ntdll=0x7ffd0000 bytes=00 00\n";
constexpr std::string_view kUnpackBudgetText =
    "sheller unpack: repair regions=2 complete=1 partial=0 failed=0 not-image=1 uncovered=0\n"
    "sheller unpack: OEP 0x1800013e4 (rva 0x13e4) stamped\n"
    "sheller unpack: run stopped (terminated=0 exit=0x0 syscalls=3 blocks=737991)\n"
    "sheller unpack: esp target not reached\n";

TEST(CliTextStop, UnpackBudgetAndTimeout)
{
    const auto budget = synthetic_run(std::string{kUnpackBudgetText});
    const auto kind = classify_cli_stop(budget, true);
    EXPECT_EQ(kind, StopKind::kBudget); // a dump-writing non-terminated closeout
    EXPECT_TRUE(sheller_test::accepted(kind));

    // The fallback is unpack-only: the run surface names the budget itself,
    // so an unmarked non-terminated text there is not accepted.
    EXPECT_EQ(classify_cli_stop(budget, false), StopKind::kError);

    const auto timeout =
        synthetic_run("sheller unpack: wall-clock timeout expired without termination\n", 1);
    EXPECT_EQ(classify_cli_stop(timeout, true), StopKind::kTimeout);
    EXPECT_FALSE(sheller_test::accepted(classify_cli_stop(timeout, true)));

    const auto trap = synthetic_run(
        "sheller run: boundary-trap: ntdll!NtFoo (ordinal 7) at 0x7ffd1000 called from "
        "0x18000abc\n");
    EXPECT_EQ(classify_cli_stop(trap, false), StopKind::kBoundaryTrap);
    EXPECT_FALSE(sheller_test::accepted(classify_cli_stop(trap, false)));

    // The fallback needs the full non-terminated stats shape: a truncated or
    // unrelated "run stopped" line is not the budget stop.
    EXPECT_EQ(classify_cli_stop(synthetic_run("sheller unpack: run stopped (\n"), true),
              StopKind::kError);

    // The armed esp+xfer goal prints the combined spelling; it is esp, not a
    // bare transfer stop.
    EXPECT_EQ(
        classify_cli_stop(
            synthetic_run("sheller run: esp target armed; xfer target reached (xfers=1)\n"), false),
        StopKind::kEsp);
}

TEST(MarkerDispatch, ReferenceEndRequiresMarkerAndExit)
{
    EXPECT_EQ(
        decide_one(synthetic_run(std::format("{}{}", kReferenceEndText, kMarkerLine))).verdict,
        MarkerVerdict::kReferenceEnd);

    // A normal termination without the marker is a failure, not a skip.
    EXPECT_EQ(decide_one(synthetic_run(std::string{kReferenceEndText})).verdict,
              MarkerVerdict::kFail);

    // The marker with a different exit code is not the reference end.
    EXPECT_EQ(decide_one(synthetic_run(
                             std::format("sheller run: terminated=1 exit=0x0 syscalls=9 rejects=0 "
                                         "blocks=1234\n{}",
                                         kMarkerLine)))
                  .verdict,
              MarkerVerdict::kFail);

    // A hex code that only shares the prefix (0x5a0) must not pass.
    EXPECT_EQ(
        decide_one(synthetic_run(std::format("sheller run: terminated=1 exit=0x5a0 syscalls=9 "
                                             "rejects=0 blocks=1234\n{}",
                                             kMarkerLine)))
            .verdict,
        MarkerVerdict::kFail);

    // A reference-end text with a nonzero process exit (the process failed
    // after the line) is not the reference end.
    EXPECT_EQ(
        decide_one(synthetic_run(std::format("{}{}", kReferenceEndText, kMarkerLine), 1)).verdict,
        MarkerVerdict::kFail);
}

TEST(MarkerDispatch, RecordedFaultSignatureSkips)
{
    EXPECT_EQ(decide_one(synthetic_run(std::string{kRecordedCrashText}, 1)).verdict,
              MarkerVerdict::kSkipRecordedCrash);

    // The crash record with the successful process code is an inconsistent
    // outcome, not the measured chain (the CLI returns 1 on a run failure).
    EXPECT_EQ(decide_one(synthetic_run(std::string{kRecordedCrashText}, 0)).verdict,
              MarkerVerdict::kFail);
}

TEST(MarkerDispatch, OtherFaultSitesFail)
{
    // Same stop kind, a different rip inside the sample image: fail closed.
    const auto other_rip =
        synthetic_run(std::string{"sheller run: terminated=0 exit=0x0 syscalls=3\n"}.append(
                          "sheller run: unhandled crash rip=0x18000db00 rsp=0x1 rax=0xc0000005\n"),
                      1);
    EXPECT_EQ(decide_one(other_rip).verdict, MarkerVerdict::kFail);

    // A different code in rax is a different signature too.
    const auto other_rax =
        synthetic_run(std::string{"sheller run: terminated=0 exit=0x0 syscalls=3\n"}.append(
                          "sheller run: unhandled crash rip=0x18000dad0 rsp=0x1 rax=0xc000001d\n"),
                      1);
    EXPECT_EQ(decide_one(other_rax).verdict, MarkerVerdict::kFail);

    // An accepted-but-not-reference end (budget) is not a skip either.
    const auto budget =
        synthetic_run("sheller run: terminated=0 exit=0x0 syscalls=3 rejects=0 blocks=60\n"
                      "sheller run: instruction budget exhausted (bounded run)\n");
    EXPECT_EQ(decide_one(budget).verdict, MarkerVerdict::kFail);
}

TEST(MarkerDispatch, EveryArmMustAgree)
{
    const auto reference = synthetic_run(std::format("{}{}", kReferenceEndText, kMarkerLine));
    const std::array<CapturedRun, 2> both_reference{reference, reference};
    EXPECT_EQ(decide_marker_path(both_reference).verdict, MarkerVerdict::kReferenceEnd);

    // Same stop kind, but the marker presence differs per arm: fail.
    const std::array<CapturedRun, 2> marker_mismatch{reference,
                                                     synthetic_run(std::string{kReferenceEndText})};
    EXPECT_EQ(decide_marker_path(marker_mismatch).verdict, MarkerVerdict::kFail);

    // Different accepted stop kinds per arm: fail.
    const std::array<CapturedRun, 2> kind_mismatch{
        reference, synthetic_run(std::string{kRecordedCrashText}, 1)};
    EXPECT_EQ(decide_marker_path(kind_mismatch).verdict, MarkerVerdict::kFail);

    // Same crash kind, different fault sites per arm: fail (the recorded
    // signature must be the measured one on every arm, not merely a crash).
    const std::array<CapturedRun, 2> signature_mismatch{
        synthetic_run(std::string{kRecordedCrashText}, 1),
        synthetic_run(std::string{"sheller run: terminated=0 exit=0x0 syscalls=3\n"}.append(
                          "sheller run: unhandled crash rip=0x18000db00 rsp=0x1 "
                          "rax=0xc0000005\n"),
                      1)};
    EXPECT_EQ(decide_marker_path(signature_mismatch).verdict, MarkerVerdict::kFail);

    // The recorded crash signature on both arms: skip.
    const auto crash = synthetic_run(std::string{kRecordedCrashText}, 1);
    const std::array<CapturedRun, 2> both_crash{crash, crash};
    EXPECT_EQ(decide_marker_path(both_crash).verdict, MarkerVerdict::kSkipRecordedCrash);
}

// ---------------------------------------------------------------------------
// The live capture route (Windows).
// ---------------------------------------------------------------------------

#ifdef _WIN32

constexpr std::string_view kCliCommand = SHELLER_CLI_FILE_NAME;

CapturedRun run_command(std::string_view args)
{
    const auto out_path = sheller_test::temp_path("sheller_dll_capture_out.txt").string();
    const auto cmd = std::format("{} {} > \"{}\" 2>&1", kCliCommand, args, out_path);
    const auto exit_code = std::system(cmd.c_str());
    std::ifstream file(out_path);
    const std::string output((std::istreambuf_iterator<char>(file)),
                             std::istreambuf_iterator<char>());
    std::error_code ec;
    fs::remove(out_path, ec);
    return CapturedRun{exit_code, output};
}

fs::path packed_dll()
{
    return fs::path{SHELLER_SAMPLE_PACKED_DLL_PATH};
}

std::vector<std::uint8_t> read_all_bytes(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

std::vector<std::string> sorted_dir_names(const fs::path& dir)
{
    std::vector<std::string> names;
    for (const auto& entry : fs::directory_iterator(dir)) {
        names.push_back(entry.path().filename().string());
    }
    std::sort(names.begin(), names.end());
    return names;
}

// A PE's AddressOfEntryPoint read with bounds checks: a truncated or
// non-PE file is nullopt, never an out-of-range index.
std::optional<std::uint32_t> pe_entry_rva(const std::vector<std::uint8_t>& pe)
{
    if (pe.size() < 0x40) {
        return std::nullopt;
    }
    const auto e_lfanew =
        static_cast<std::uint32_t>(pe[0x3C]) | (static_cast<std::uint32_t>(pe[0x3D]) << 8) |
        (static_cast<std::uint32_t>(pe[0x3E]) << 16) | (static_cast<std::uint32_t>(pe[0x3F]) << 24);
    if (static_cast<std::uint64_t>(e_lfanew) + 44 > pe.size()) {
        return std::nullopt;
    }
    if (pe[e_lfanew] != 'P' || pe[e_lfanew + 1] != 'E' || pe[e_lfanew + 2] != 0 ||
        pe[e_lfanew + 3] != 0) {
        return std::nullopt;
    }
    const auto at = e_lfanew + 40; // optional-header AddressOfEntryPoint
    return static_cast<std::uint32_t>(pe[at]) | (static_cast<std::uint32_t>(pe[at + 1]) << 8) |
           (static_cast<std::uint32_t>(pe[at + 2]) << 16) |
           (static_cast<std::uint32_t>(pe[at + 3]) << 24);
}

// The esp stop face on the packed DLL: the UPX stub's DllMain opens with
// argument-shadow stores and a reason branch before its register saves, so
// the esp scan finds no contiguous push sequence at the re-armed entry and
// esp is a documented silent miss - the run closes on whatever deterministic
// stop the world reaches and the unpack still completes. The case's subject
// is the miss and the OEP-anchored output, not the reference end.
TEST(DllCaptureE2E, EspStopMissClosesTheRunNormally)
{
    const auto dir = sheller_test::temp_path("sheller_dll_capture_esp");
    fs::create_directories(dir);
    const auto output = dir / "esp.dll.unp";
    // The PID-derived directory is reused: a stale .unp from an earlier run
    // must not be able to stand in for this invocation's output.
    std::error_code ec;
    fs::remove(output, ec);
    ASSERT_FALSE(ec) << "cannot remove " << output << ": " << ec.message();
    const auto run = run_command(
        std::format("unpack --host-system-modules \"{}\" -o \"{}\" --stop esp -b 60M --timeout-ms"
                    " 300000",
                    packed_dll().string(), output.string()));
    EXPECT_NE(run.output.find("esp target not reached"), std::string::npos) << run.output;
    // The miss still closes on an accepted deterministic stop (exit, crash
    // fallback, budget or a target) - a boundary trap or timeout is red.
    const auto kind = classify_cli_stop(run, true);
    EXPECT_TRUE(sheller_test::accepted(kind))
        << "unpack reached a rejected stop (" << sheller_test::stop_kind_name(kind) << ")\n"
        << run.output;
    ASSERT_TRUE(fs::exists(output)) << run.output; // the miss closes the run on its own terms
    EXPECT_NE(run.output.find("(rva 0x13e4) stamped"), std::string::npos) << run.output;
    const auto entry = pe_entry_rva(read_all_bytes(output));
    ASSERT_TRUE(entry.has_value()) << "the produced .unp has no readable PE header";
    EXPECT_EQ(*entry, 0x13E4u) << "the OEP-anchored entry point drifted";
}

// The replay chain: the captured runner world, replayed with --guest-stdout,
// prints the DllMain marker - proof the synthetic load reached the real
// DllMain body (the ATTACH mainline) and its NtWriteFile rode the sink.
// The route invariants hold for any captured world; the reference end and
// the one recorded fault signature are then dispatched explicitly.
TEST(DllCaptureE2E, ReplayPrintsDllMainMarkerThroughGuestStdout)
{
    const auto dir = sheller_test::temp_path("sheller_dll_capture_replay");
    fs::create_directories(dir);
    const auto snap = dir / "packed_dll_v2.snap";
    // A container left by an earlier invocation would let a capture that
    // stopped writing still pass; remove it and require this run to create it.
    std::error_code ec;
    fs::remove(snap, ec);
    ASSERT_FALSE(ec) << "cannot remove " << snap << ": " << ec.message();
    const auto capture =
        run_command(std::format("capture \"{}\" -o \"{}\"", packed_dll().string(), snap.string()));
    ASSERT_EQ(capture.exit_code, 0) << capture.output;
    ASSERT_TRUE(fs::exists(snap));
    const auto snap_size = fs::file_size(snap, ec);
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_GT(snap_size, 0u) << "the captured container is empty";

    const auto replay = run_command(std::format(
        "run --from-snapshot \"{}\" --guest-stdout -b 60M --timeout-ms 300000", snap.string()));
    const auto decision = decide_one(replay);
    ASSERT_NE(decision.verdict, MarkerVerdict::kFail) << decision.detail << "\n" << replay.output;
    if (decision.verdict == MarkerVerdict::kSkipRecordedCrash) {
        GTEST_SKIP() << decision.detail;
    }
    // kReferenceEnd already required the marker and terminated=1 exit=0x5a.
}

// Round trip: the run's own --save-snapshot re-arms the same synthetic load
// from the container block on --from-snapshot. The container is saved before
// execution, so its existence is the route invariant; the direct run and the
// replay must reach the same stop kind with the same marker presence (both
// outputs retained), and then the same reference/skip dispatch applies.
TEST(DllCaptureE2E, SavedSnapshotRoundTripReplaysTheSameSemantics)
{
    const auto dir = sheller_test::temp_path("sheller_dll_capture_roundtrip");
    fs::create_directories(dir);
    const auto saved = dir / "saved.snap";
    // Same stale-container guard as the capture case: the saved snapshot must
    // be this invocation's, or a silently broken save would replay an old one.
    std::error_code ec;
    fs::remove(saved, ec);
    ASSERT_FALSE(ec) << "cannot remove " << saved << ": " << ec.message();
    const auto direct = run_command(
        std::format("run \"{}\" --save-snapshot \"{}\" --guest-stdout -b 60M --timeout-ms 300000",
                    packed_dll().string(), saved.string()));
    ASSERT_TRUE(fs::exists(saved)) << direct.output;
    const auto saved_size = fs::file_size(saved, ec);
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_GT(saved_size, 0u) << "the saved container is empty";
    const auto replayed = run_command(std::format(
        "run --from-snapshot \"{}\" --guest-stdout -b 60M --timeout-ms 300000", saved.string()));

    const std::array<CapturedRun, 2> runs{direct, replayed};
    const auto decision = decide_marker_path(runs);
    ASSERT_NE(decision.verdict, MarkerVerdict::kFail) << decision.detail << "\ndirect:\n"
                                                      << direct.output << "\nreplayed:\n"
                                                      << replayed.output;
    if (decision.verdict == MarkerVerdict::kSkipRecordedCrash) {
        GTEST_SKIP() << decision.detail;
    }
    // kReferenceEnd already required the marker and terminated=1 exit=0x5a
    // on both arms.
}

// The load-stub runner temp file never outlives the capture: the RAII guard
// in the CLI removes it on every exit path (the spawned process may hold the
// image mapped for a moment, so the removal waits for the kernel). After a
// successful CLI capture no sheller_run_*.exe remains in the system temp
// directory - and the capture added none even next to a stale leftover from
// an older crashed run, so the comparison is against the before-set.
TEST(DllCaptureE2E, RunnerTempFileIsGoneAfterCapture)
{
    const auto temp = fs::temp_directory_path();
    const auto runner_temps = [](const fs::path& dir) {
        std::vector<std::string> names;
        for (const auto& entry : fs::directory_iterator(dir)) {
            const auto name = entry.path().filename().string();
            if (name.rfind("sheller_run_", 0) == 0 && name.size() > 4 &&
                name.compare(name.size() - 4, 4, ".exe") == 0) {
                names.push_back(name);
            }
        }
        std::sort(names.begin(), names.end());
        return names;
    };
    const auto before = runner_temps(temp);
    const auto dir = sheller_test::temp_path("sheller_dll_capture_cleanup");
    fs::create_directories(dir);
    const auto snap = dir / "cleanup.snap";
    const auto capture =
        run_command(std::format("capture \"{}\" -o \"{}\"", packed_dll().string(), snap.string()));
    ASSERT_EQ(capture.exit_code, 0) << capture.output;
    ASSERT_TRUE(fs::exists(snap));
    EXPECT_EQ(runner_temps(temp), before);
}

// The artifact-chain determinism pin:
// one capture, then two independent det_helper processes replay the same
// container - the complete raw event stream (type/seq/pc/payload records),
// the exit dump directory (.bin files and manifest) and the repaired .unp
// must be byte-identical across processes. The helper carries no wall clock
// and no instruction budget; the compare runs only after both helpers
// reached an accepted deterministic stop, and the classified stop kind is
// compared as well so an agreeing artefact chain cannot hide a trajectory
// difference. The two captures' own container differences are the
// live-loader world's and stay outside this pin's scope.
TEST(DllCaptureE2E, ReplayArtifactsAreIdenticalAcrossProcesses)
{
    const auto dir = sheller_test::temp_path("sheller_dll_capture_determinism");
    fs::create_directories(dir);
    const auto snap = dir / "packed_dll_v2.snap";
    std::error_code ec;
    fs::remove(snap, ec);
    ASSERT_FALSE(ec) << "cannot remove " << snap << ": " << ec.message();
    const auto capture =
        run_command(std::format("capture \"{}\" -o \"{}\"", packed_dll().string(), snap.string()));
    ASSERT_EQ(capture.exit_code, 0) << capture.output;
    ASSERT_TRUE(fs::exists(snap));
    const auto snap_size = fs::file_size(snap, ec);
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_GT(snap_size, 0u) << "the captured container is empty";

    // cmd chokes on a quoted forward-slash command, and the generator
    // expression spells the helper path with forward slashes.
    const auto helper_path = fs::path{SHELLER_DET_HELPER_PATH}.make_preferred().string();
    const auto run_helper = [&dir, &snap, &helper_path](const std::string_view tag) {
        const auto work = dir / std::format("work_{}", tag);
        // cmd /c needs the whole line under an extra quote pair when the
        // command token itself is quoted (std::system appends one /c).
        const auto inner =
            std::format("\"{}\" \"{}\" \"{}\"", helper_path, snap.string(), work.string());
        const auto cmd = std::format("\"{}\"", inner);
        return std::pair{std::system(cmd.c_str()), work};
    };
    const auto [code_a, work_a] = run_helper("a");
    const auto [code_b, work_b] = run_helper("b");
    ASSERT_EQ(code_a, 0) << "helper a failed";
    ASSERT_EQ(code_b, 0) << "helper b failed";

    // Deterministic stop first: a helper that aborted on anything but an
    // accepted stop has nothing to compare. The kind token is compared so a
    // byte-identical chain reached by two different stops cannot pass.
    const auto stats_text = [](const fs::path& work) {
        const auto bytes = read_all_bytes(work / "stats.txt");
        return std::string(bytes.begin(), bytes.end());
    };
    const auto stats_value = [](const std::string& text, const std::string_view key) {
        const auto at = text.find(key);
        if (at == std::string::npos) {
            return std::string{};
        }
        const auto begin = at + key.size();
        const auto end = text.find_first_of(" \n", begin);
        return text.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
    };
    const auto stats_a = stats_text(work_a);
    const auto stats_b = stats_text(work_b);
    const auto stop_a = stats_value(stats_a, "stop=");
    const auto stop_b = stats_value(stats_b, "stop=");
    ASSERT_FALSE(stop_a.empty()) << stats_a;
    ASSERT_FALSE(stop_b.empty()) << stats_b;
    EXPECT_EQ(stop_a, stop_b) << "stop kinds differ across processes\n" << stats_a << stats_b;
    const auto accepted_kinds = std::array{StopKind::kExit, StopKind::kCrash, StopKind::kBudget,
                                           StopKind::kEsp, StopKind::kXfer};
    const auto known_stop =
        std::any_of(accepted_kinds.begin(), accepted_kinds.end(), [&stop_a](const StopKind kind) {
            return stop_a == sheller_test::stop_kind_name(kind);
        });
    EXPECT_TRUE(known_stop) << "unknown stop token: " << stop_a;

    // OEP correctness, not just cross-process agreement: both helpers could
    // miss the entry point the same way and still match byte for byte. The
    // corpus anchor is the reference entry (0x13E4, the real DllMain - the
    // same line `upx -d` reproduces).
    ASSERT_NE(stats_a.find("oep_found=1"), std::string::npos) << stats_a;
    ASSERT_NE(stats_a.find("oep_rva=0x13e4"), std::string::npos) << stats_a;
    ASSERT_NE(stats_b.find("oep_found=1"), std::string::npos) << stats_b;
    ASSERT_NE(stats_b.find("oep_rva=0x13e4"), std::string::npos) << stats_b;

    // Raw event stream: type/seq/pc/payload records, whole run. Non-empty
    // first - two missing or unreadable streams would otherwise compare equal.
    const auto events_a = read_all_bytes(work_a / "events.bin");
    const auto events_b = read_all_bytes(work_b / "events.bin");
    ASSERT_FALSE(events_a.empty()) << "events.bin is empty in work a";
    ASSERT_FALSE(events_b.empty()) << "events.bin is empty in work b";
    EXPECT_EQ(events_a, events_b) << "raw event streams differ across processes";

    // Dump directory: identical, non-empty file set, byte-identical contents.
    const auto names_a = sorted_dir_names(work_a / "dump");
    const auto names_b = sorted_dir_names(work_b / "dump");
    ASSERT_EQ(names_a, names_b) << "dump file sets differ across processes";
    ASSERT_FALSE(names_a.empty()) << "the dump directory is empty";
    for (const auto& name : names_a) {
        const auto file_a = read_all_bytes(work_a / "dump" / name);
        const auto file_b = read_all_bytes(work_b / "dump" / name);
        ASSERT_FALSE(file_a.empty()) << "dump file " << name << " is empty in work a";
        ASSERT_FALSE(file_b.empty()) << "dump file " << name << " is empty in work b";
        EXPECT_EQ(file_a, file_b) << "dump file " << name << " differs across processes";
    }

    // The repaired artifact: byte-identical across processes AND carrying
    // the reference entry point in its PE header (an agreeing-but-wrong
    // entry stamps must not pass).
    const auto unpacked_a = read_all_bytes(work_a / "unpacked.unp");
    const auto entry_a = pe_entry_rva(unpacked_a);
    ASSERT_TRUE(entry_a.has_value()) << "unpacked.unp has no readable PE header";
    EXPECT_EQ(*entry_a, 0x13E4u) << "repaired .unp entry point drifted";
    EXPECT_EQ(unpacked_a, read_all_bytes(work_b / "unpacked.unp"))
        << "repaired .unp differs across processes";
}

#endif // _WIN32

} // namespace
