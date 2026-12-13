// Syscall number resolution tests: a synthetic ntdll built
// in guest memory (minimal PE header + export directory + stubs) exercises
// the export walk and the stub-immediate decode; the semantic dispatch tests
// prove the policy table honors by-name registered numbers. Portable: uc
// works on every platform.

#include "syscall_number_map.h"

#include "fake_ntdll.hpp"
#include "syscall_policy.h"

#include <unicorn/unicorn.h>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

namespace syscalls = sheller::syscalls;

using sheller_test::build_fake_ntdll;
using sheller_test::kNtdllBase;
using sheller_test::kNtdllImageSize;

class SyscallNumberMap : public testing::Test {
  protected:
    void SetUp() override
    {
        ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &uc_), UC_ERR_OK);
        ASSERT_EQ(uc_mem_map(uc_, kNtdllBase, kNtdllImageSize, UC_PROT_ALL), UC_ERR_OK);
        const auto image = build_fake_ntdll();
        ASSERT_EQ(uc_mem_write(uc_, kNtdllBase, image.data(), image.size()), UC_ERR_OK);
    }

    void TearDown() override
    {
        if (uc_ != nullptr) {
            uc_close(uc_);
        }
    }

    uc_engine* uc_ = nullptr;
};

TEST_F(SyscallNumberMap, DiagnosticFixtureWalk)
{
    // Temp: mirrors the enumerate walk step by step to expose the mismatch.
    const auto read_u32_at = [this](std::uint64_t a) {
        std::uint32_t v = 0;
        uc_mem_read(uc_, a, &v, sizeof v);
        return v;
    };
    EXPECT_EQ(read_u32_at(kNtdllBase + 0x3C), 0x40U);
    EXPECT_EQ(read_u32_at(kNtdllBase + 0x40), 0x4550U);
    EXPECT_EQ(read_u32_at(kNtdllBase + 0x58), 0x20BU);
    EXPECT_EQ(read_u32_at(kNtdllBase + 0xC8), 0x2000U);
    EXPECT_EQ(read_u32_at(kNtdllBase + 0x2014), 3U);
    EXPECT_EQ(read_u32_at(kNtdllBase + 0x201C), 0x150U);
    EXPECT_EQ(read_u32_at(kNtdllBase + 0x2020), 0x160U);
    EXPECT_EQ(read_u32_at(kNtdllBase + 0x2024), 0x170U);
    EXPECT_EQ(read_u32_at(kNtdllBase + 0x160), 0x180U);

    std::uint8_t name_bytes[20] = {};
    uc_mem_read(uc_, kNtdllBase + 0x180, name_bytes, sizeof name_bytes);
    EXPECT_EQ(std::memcmp(name_bytes, "NtTerminateProcess", 18), 0);

    std::uint8_t stub_bytes[8] = {};
    uc_mem_read(uc_, kNtdllBase + 0x3000, stub_bytes, sizeof stub_bytes);
    EXPECT_EQ(stub_bytes[0], 0x4C);
    EXPECT_EQ(stub_bytes[3], 0xB8);
}

TEST_F(SyscallNumberMap, DecodesNtStubNumbers)
{
    const auto entries = syscalls::enumerate_ntdll_syscalls(uc_, kNtdllBase);
    ASSERT_EQ(entries.size(), 2U);
    EXPECT_EQ(entries[0].number, 0x1234U);
    EXPECT_STREQ(entries[0].name.data(), "NtTerminateProcess");
    EXPECT_EQ(entries[1].number, 0x5678U);
    EXPECT_STREQ(entries[1].name.data(), "NtProtectVirtualMemory");
}

TEST(PolicySemanticDispatch, ByNameRegisteredNumberHonorsSemantics)
{
    // A policy registered on an arbitrary "real" number honors the builtin
    // semantics - number keys are pure data (design: semantic dispatch).
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kTerminateProcess);

    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rdx = 0x5678;
    frame.rcx = ~std::uint64_t{0}; // explicit current-process handle
    const syscalls::WriteSink null_sink{};
    const auto outcome = syscalls::dispatch_syscall(table, nullptr, frame, null_sink);
    EXPECT_TRUE(outcome.terminate);
    EXPECT_EQ(outcome.exit_code, 0x5678U);
}

TEST(PolicySemanticDispatch, TerminateProcessNullHandleReturnsPending)
{
    // NtTerminateProcess(NULL) marks the process terminating and returns
    // STATUS_PENDING to the surviving caller - the DLL detach walk (and the
    // CRT's stdio flush) continues on the native exit path.
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kTerminateProcess);

    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0; // NULL = current process, pending semantics
    frame.rdx = 0x5678;
    const syscalls::WriteSink null_sink{};
    const auto outcome = syscalls::dispatch_syscall(table, nullptr, frame, null_sink);
    EXPECT_FALSE(outcome.terminate);
    EXPECT_EQ(outcome.status, syscalls::kStatusPending);
}

TEST(PolicySemanticDispatch, UnregisteredNumberDefaultsToDeny)
{
    syscalls::PolicyTable table;
    syscalls::SyscallFrame frame{};
    frame.number = 0x9999;
    const syscalls::WriteSink null_sink{};
    const auto outcome = syscalls::dispatch_syscall(table, nullptr, frame, null_sink);
    EXPECT_TRUE(outcome.rejected);
    EXPECT_EQ(outcome.status, syscalls::kStatusAccessDenied);
}

// NtMapViewOfSection's *ViewSize (argument 7) rides
// the stack-arg window as a POINTER - the real loader passes
// &LdrEntry->ViewSize, and answering anywhere but the pointed-at variable
// leaves the loader's LDR size field at zero: the post-map
// RtlImageNtHeaderEx(base, 0) deep validation then fails the load with
// STATUS_INVALID_IMAGE_FORMAT. The outcome must carry the dereferenced
// pointer, not the stack-slot address.
TEST_F(SyscallNumberMap, MapViewAnswersCallersViewSizePointer)
{
    ASSERT_EQ(uc_mem_map(uc_, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    constexpr std::uint64_t kStackBase = 0x7FF900000000;
    constexpr std::uint64_t kViewSizePtr = kStackBase + 0x800;
    constexpr std::uint64_t kRsp = kStackBase + 0x1000;
    const std::uint64_t slot_value = kViewSizePtr;
    ASSERT_EQ(uc_mem_write(uc_, kRsp + 0x38, &slot_value, sizeof slot_value), UC_ERR_OK);

    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kMapViewOfSection);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0x5EC70001; // section handle (parse-only here)
    frame.r8 = kStackBase + 0x900;
    frame.rsp = kRsp;
    const syscalls::WriteSink null_sink{};
    const auto outcome = syscalls::dispatch_syscall(table, uc_, frame, null_sink);
    ASSERT_TRUE(outcome.map_view);
    EXPECT_EQ(outcome.map_view_base_ptr, kStackBase + 0x900);
    EXPECT_EQ(outcome.map_view_size_ptr, kViewSizePtr);
}

// Fail-soft: an unreadable argument stack answers the base only - no size
// answer, no fault.
TEST_F(SyscallNumberMap, MapViewUnreadableStackKeepsBaseAnswer)
{
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kMapViewOfSection);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0x5EC70001;
    frame.r8 = 0x7FF900000900;
    frame.rsp = 0x5000; // unmapped
    const syscalls::WriteSink null_sink{};
    const auto outcome = syscalls::dispatch_syscall(table, uc_, frame, null_sink);
    ASSERT_TRUE(outcome.map_view);
    EXPECT_EQ(outcome.map_view_base_ptr, 0x7FF900000900U);
    EXPECT_EQ(outcome.map_view_size_ptr, 0U);
}

// kQueryZero's ReturnLength reports the bytes actually written - the real
// kernel always fills it in, and strict callers treat a zero as a failed
// query.
TEST_F(SyscallNumberMap, QueryZeroReportsWrittenLength)
{
    ASSERT_EQ(uc_mem_map(uc_, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    constexpr std::uint64_t kStackBase = 0x7FF900000000;
    constexpr std::uint64_t kRetLenPtr = kStackBase + 0x800;
    constexpr std::uint64_t kRsp = kStackBase + 0x1000;
    const std::uint64_t slot_value = kRetLenPtr;
    ASSERT_EQ(uc_mem_write(uc_, kRsp + 0x28, &slot_value, sizeof slot_value), UC_ERR_OK);
    constexpr std::uint64_t kZero = 0;
    ASSERT_EQ(uc_mem_write(uc_, kRetLenPtr, &kZero, sizeof kZero), UC_ERR_OK);

    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kQueryZero);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.r8 = kStackBase + 0x900; // info buffer
    frame.r9 = 48;                 // requested length
    frame.rsp = kRsp;
    const syscalls::WriteSink null_sink{};
    const auto outcome = syscalls::dispatch_syscall(table, uc_, frame, null_sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint64_t reported = 0;
    ASSERT_EQ(uc_mem_read(uc_, kRetLenPtr, &reported, sizeof reported), UC_ERR_OK);
    EXPECT_EQ(reported, 48U);
}

// NtOpenEvent of the loader's post-map notification event: a deterministic
// constant handle nothing dereferences - the denial was fatal to the load.
TEST_F(SyscallNumberMap, OpenEventAnswersDeterministicHandle)
{
    ASSERT_EQ(uc_mem_map(uc_, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    constexpr std::uint64_t kHandlePtr = 0x7FF900000800;
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kOpenEvent);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = kHandlePtr;
    const syscalls::WriteSink null_sink{};
    const auto outcome = syscalls::dispatch_syscall(table, uc_, frame, null_sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint64_t handle = 0;
    ASSERT_EQ(uc_mem_read(uc_, kHandlePtr, &handle, sizeof handle), UC_ERR_OK);
    EXPECT_EQ(handle, 0x5ECB0001U);
}

// NtQueryPerformanceCounter: the syscalls layer parses the request only -
// the counter answer comes from the engine's virtual clock (the engine-side
// apply pins the derived counter and the nonzero policy frequency; see the
// virtual_clock_test binary).
TEST_F(SyscallNumberMap, QueryPerformanceCounterParsesForTheEngineClock)
{
    ASSERT_EQ(uc_mem_map(uc_, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    constexpr std::uint64_t kCounterPtr = 0x7FF900000800;
    constexpr std::uint64_t kFreqPtr = 0x7FF900000810;
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kQueryPerformanceCounter);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = kCounterPtr;
    frame.rdx = kFreqPtr;
    // uc_mem_map hands out zeroed pages: write a canary so "the parse wrote
    // nothing" is observable.
    const std::uint64_t canary = 0x5A5A;
    ASSERT_EQ(uc_mem_write(uc_, kCounterPtr, &canary, sizeof canary), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(uc_, kFreqPtr, &canary, sizeof canary), UC_ERR_OK);
    const syscalls::WriteSink null_sink{};
    const auto outcome = syscalls::dispatch_syscall(table, uc_, frame, null_sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_TRUE(outcome.query_performance);
    EXPECT_EQ(outcome.qpc_counter_ptr, kCounterPtr);
    EXPECT_EQ(outcome.qpc_frequency_ptr, kFreqPtr);
    // The parse writes nothing: the engine apply owns both out-parameters.
    std::uint64_t value = 0x5A5A;
    ASSERT_EQ(uc_mem_read(uc_, kCounterPtr, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, 0x5A5AU);
    ASSERT_EQ(uc_mem_read(uc_, kFreqPtr, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, 0x5A5AU);
}

// The AppPolicy preamble's thread-token open: the desktop answer for a plain
// main thread is STATUS_NO_TOKEN (not the old default-denial ACCESS_DENIED -
// the real denial sent the replayed loader down an error branch native never
// walks).
TEST(PolicySemanticDispatch, OpenThreadTokenRejectsWithNativeNoToken)
{
    syscalls::PolicyTable table;
    table.set_entry(0x1234, syscalls::PolicyEntry{.kind = syscalls::EntryKind::kReject,
                                                  .reject_status = syscalls::kStatusNoToken,
                                                  .builtin = syscalls::BuiltinHandler::kNone});
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    const syscalls::WriteSink null_sink{};
    const auto outcome = syscalls::dispatch_syscall(table, nullptr, frame, null_sink);
    EXPECT_TRUE(outcome.rejected);
    EXPECT_EQ(outcome.status, syscalls::kStatusNoToken);
    EXPECT_EQ(syscalls::kStatusNoToken, 0xC000007CU);
}

// NtWriteFile's Length is a ULONG carried in the low half of a stack slot. The
// handler must read that width, not the whole qword: a console write of 483
// bytes sits in slot 0x2ea000001e3 (upper half = the neighbouring ByteOffset
// padding), and a qword read turned it into a ~2.9 TiB host allocation
// (STATUS-less std::bad_alloc, process exit 0xE06D7363). The contract: the
// four-byte value is served verbatim and the bytes reach the sink.
TEST(SyscallWriteFileLength, ReadsLengthAtItsOwnUlWidth)
{
    uc_engine* uc = nullptr;
    ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &uc), UC_ERR_OK);
    ASSERT_EQ(uc_mem_map(uc, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    constexpr std::uint64_t kRsp = 0x7FF900001000;
    constexpr std::uint64_t kBuffer = 0x7FF900000800;
    // The guest's four bytes, and the qword as it sits in the slot (upper
    // half garbage, as a caller that only wrote the ULONG leaves it).
    const std::uint32_t length = 0x1e3;
    const std::uint64_t slot = 0x2ea000001e3ULL;
    const std::vector<std::uint8_t> payload(length, 0x41);
    ASSERT_EQ(uc_mem_write(uc, kBuffer, payload.data(), payload.size()), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x30, &kBuffer, sizeof kBuffer), UC_ERR_OK); // Buffer
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x38, &slot, sizeof slot), UC_ERR_OK);       // Length

    std::vector<std::uint8_t> written;
    const syscalls::WriteSink sink{
        &written, [](void* context, const std::uint8_t* data, std::size_t size) {
            auto& out = *static_cast<std::vector<std::uint8_t>*>(context);
            out.insert(out.end(), data, data + size);
        }};
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kWriteFile);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0xc; // FileHandle (unused by the parse)
    frame.rsp = kRsp;
    const auto outcome = syscalls::dispatch_syscall(table, uc, frame, sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    ASSERT_EQ(written.size(), static_cast<std::size_t>(length));
    EXPECT_EQ(written.front(), 0x41);
    uc_close(uc);
}

// A Length above the host cap answers STATUS_INVALID_PARAMETER before any
// allocation and never reaches the sink. 4 GiB is representable as a ULONG, so
// the type alone cannot be the bound.
TEST(SyscallWriteFileLength, OversizedLengthIsRejectedNotAllocated)
{
    uc_engine* uc = nullptr;
    ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &uc), UC_ERR_OK);
    ASSERT_EQ(uc_mem_map(uc, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    constexpr std::uint64_t kRsp = 0x7FF900001000;
    const std::uint64_t buffer = 0x7FF900000800;
    const std::uint32_t length = 0xFFFFFFFFu; // ULONG_MAX: past kMaxWriteBytes
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x30, &buffer, sizeof buffer), UC_ERR_OK); // Buffer
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x38, &length, sizeof length), UC_ERR_OK); // Length

    std::size_t sink_calls = 0;
    const syscalls::WriteSink sink{&sink_calls,
                                   [](void* context, const std::uint8_t*, std::size_t) {
                                       ++*static_cast<std::size_t*>(context);
                                   }};
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kWriteFile);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0xc;
    frame.rsp = kRsp;
    const auto outcome = syscalls::dispatch_syscall(table, uc, frame, sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusInvalidParameter);
    EXPECT_EQ(sink_calls, 0U);
    uc_close(uc);
}

// The order matters: a legal Length over an unreadable Buffer answers
// ACCESS_VIOLATION and the sink sees nothing - the pre-fix code allocated the
// whole count first and only then discovered the span was unreadable.
TEST(SyscallWriteFileLength, UnreadableBufferRejectsBeforeTheSink)
{
    uc_engine* uc = nullptr;
    ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &uc), UC_ERR_OK);
    ASSERT_EQ(uc_mem_map(uc, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    constexpr std::uint64_t kRsp = 0x7FF900001000;
    const std::uint64_t unreadable = 0x500000; // never mapped in this guest
    const std::uint32_t length = 0x40;
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x30, &unreadable, sizeof unreadable), UC_ERR_OK); // Buffer
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x38, &length, sizeof length), UC_ERR_OK);         // Length

    std::size_t sink_calls = 0;
    const syscalls::WriteSink sink{&sink_calls,
                                   [](void* context, const std::uint8_t*, std::size_t) {
                                       ++*static_cast<std::size_t*>(context);
                                   }};
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kWriteFile);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0xc;
    frame.rsp = kRsp;
    const auto outcome = syscalls::dispatch_syscall(table, uc, frame, sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusAccessViolation);
    EXPECT_EQ(sink_calls, 0U);
    uc_close(uc);
}

// The cap edge: exactly kMaxWriteBytes is served, one byte more is refused.
// A test that only checks ULONG_MAX cannot tell a late check from a missing
// one; this pins the boundary itself.
TEST(SyscallWriteFileLength, CapEdgeIsInclusiveAndTheNextByteRefused)
{
    uc_engine* uc = nullptr;
    ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &uc), UC_ERR_OK);
    // Map enough for the largest served request (the cap is a compile-time
    // constant; the engine only ever reads it, never allocates the whole span
    // here because the test maps it explicitly).
    const std::uint64_t span = syscalls::kMaxWriteBytes + 0x10000;
    constexpr std::uint64_t kBase = 0x600000000000ULL;
    ASSERT_EQ(uc_mem_map(uc, kBase, static_cast<std::size_t>(span), UC_PROT_ALL), UC_ERR_OK);
    constexpr std::uint64_t kRsp = 0x7FF900001000;
    ASSERT_EQ(uc_mem_map(uc, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    const std::uint64_t buffer = kBase;
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x30, &buffer, sizeof buffer), UC_ERR_OK); // Buffer

    std::size_t sink_bytes = 0;
    const syscalls::WriteSink sink{&sink_bytes,
                                   [](void* context, const std::uint8_t*, std::size_t size) {
                                       *static_cast<std::size_t*>(context) += size;
                                   }};
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kWriteFile);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0xc;
    frame.rsp = kRsp;

    const std::uint32_t at_cap = static_cast<std::uint32_t>(syscalls::kMaxWriteBytes);
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x38, &at_cap, sizeof at_cap), UC_ERR_OK); // Length
    auto outcome = syscalls::dispatch_syscall(table, uc, frame, sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_EQ(sink_bytes, static_cast<std::size_t>(at_cap));

    sink_bytes = 0;
    const std::uint32_t over = at_cap + 1;
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x38, &over, sizeof over), UC_ERR_OK);
    outcome = syscalls::dispatch_syscall(table, uc, frame, sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusInvalidParameter);
    EXPECT_EQ(sink_bytes, 0U);
    uc_close(uc);
}

// Zero-length semantics, pinned: a zero Length succeeds without touching
// Buffer, even when the rest of the argument window past the Length slot is
// unmapped. The pre-fix path required all five slots readable even for a
// zero-byte write; this records the intended narrowing of that requirement - a
// zero write has no Buffer to validate, so only the Length slot must be read.
TEST(SyscallWriteFileLength, ZeroLengthSucceedsWithoutTouchingBuffer)
{
    uc_engine* uc = nullptr;
    ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &uc), UC_ERR_OK);
    // Only the Length slot's page is mapped; ByteOffset/Key past it are not.
    constexpr std::uint64_t kRsp = 0x7FF900001000;
    ASSERT_EQ(uc_mem_map(uc, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    const std::uint32_t zero = 0;
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x38, &zero, sizeof zero), UC_ERR_OK); // Length = 0
    // A buffer pointer that would fault if dereferenced.
    const std::uint64_t bad_buffer = 0x500000;
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x30, &bad_buffer, sizeof bad_buffer), UC_ERR_OK);

    std::size_t sink_calls = 0;
    const syscalls::WriteSink sink{&sink_calls,
                                   [](void* context, const std::uint8_t*, std::size_t) {
                                       ++*static_cast<std::size_t*>(context);
                                   }};
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kWriteFile);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0xc;
    frame.rsp = kRsp;
    const auto outcome = syscalls::dispatch_syscall(table, uc, frame, sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_EQ(sink_calls, 0U);
    uc_close(uc);
}

// A readable-and-mapped span is still refused when the page is not readable:
// uc_mem_read succeeds on UC_PROT_NONE, so the copy's return code alone cannot
// establish guest readability - the pre-check must. The sink stays empty and
// nothing is allocated for a span the guest itself could not read.
TEST(SyscallWriteFileLength, NonReadableBufferRejectsBeforeTheSink)
{
    uc_engine* uc = nullptr;
    ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &uc), UC_ERR_OK);
    constexpr std::uint64_t kRsp = 0x7FF900001000;
    constexpr std::uint64_t kBuffer = 0x30000000;
    ASSERT_EQ(uc_mem_map(uc, 0x7FF900000000, 0x10000, UC_PROT_ALL), UC_ERR_OK);
    ASSERT_EQ(uc_mem_map(uc, kBuffer, 0x1000, UC_PROT_NONE), UC_ERR_OK);
    const std::uint32_t length = 0x10;
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x30, &kBuffer, sizeof kBuffer), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(uc, kRsp + 0x38, &length, sizeof length), UC_ERR_OK);

    std::size_t sink_calls = 0;
    const syscalls::WriteSink sink{&sink_calls,
                                   [](void* context, const std::uint8_t*, std::size_t) {
                                       ++*static_cast<std::size_t*>(context);
                                   }};
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kWriteFile);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0xc;
    frame.rsp = kRsp;
    const auto outcome = syscalls::dispatch_syscall(table, uc, frame, sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusAccessViolation);
    EXPECT_EQ(sink_calls, 0U);
    uc_close(uc);
}

// The x86 int-2E shape: the frame carries arguments 5..9 out of band in
// stack_args, four-byte values already zero-extended. A Length there is served
// at the same width and reaches the sink - the width fix must not regress the
// WoW64 path.
TEST(SyscallWriteFileLength, Int2eWindowServesTheZeroExtendedLength)
{
    uc_engine* uc = nullptr;
    ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_32, &uc), UC_ERR_OK);
    constexpr std::uint64_t kBuffer = 0x10000000;
    constexpr std::uint32_t kLength = 0x20;
    std::vector<std::uint8_t> payload(kLength, 0x5A);
    ASSERT_EQ(uc_mem_map(uc, kBuffer, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(uc, kBuffer, payload.data(), payload.size()), UC_ERR_OK);

    std::array<std::uint64_t, syscalls::kFrameStackArgCount> window{};
    window[0] = 0;       // IoStatusBlock
    window[1] = kBuffer; // Buffer
    window[2] = kLength; // Length (zero-extended 4-byte value)
    window[3] = 0;       // ByteOffset
    window[4] = 0;       // Key

    std::vector<std::uint8_t> written;
    const syscalls::WriteSink sink{
        &written, [](void* context, const std::uint8_t* data, std::size_t size) {
            auto& out = *static_cast<std::vector<std::uint8_t>*>(context);
            out.insert(out.end(), data, data + size);
        }};
    syscalls::PolicyTable table;
    table.set_builtin(0x1234, syscalls::BuiltinHandler::kWriteFile);
    syscalls::SyscallFrame frame{};
    frame.number = 0x1234;
    frame.rcx = 0xc;
    frame.stack_args = &window;
    const auto outcome = syscalls::dispatch_syscall(table, uc, frame, sink);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    ASSERT_EQ(written.size(), static_cast<std::size_t>(kLength));
    EXPECT_EQ(written.front(), 0x5A);
    uc_close(uc);
}

} // namespace
