// NtCreateEvent / NtDuplicateObject loader builtins: the policy-layer event
// handle write-back, the engine-side pseudo-handle duplication validated on
// the write ledger, the deferred name-parsed registration, and the
// completed-call event each invocation emits; plus the NtCreateThreadEx
// dual-ABI parse (synthetic contract vs. real-number stack arguments,
// issue 17). Portable: uc works on every platform; nothing here touches a
// host sample.

#include "exception_pipeline.h"
#include "run.h"
#include "run_facts.h"
#include "syscall_dispatch.h"
#include "syscall_number_map.h"
#include "syscall_policy.h"
#include "write_ledger.h"

#include <sheller/events.h>

#include <unicorn/unicorn.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace engine = sheller::engine;
namespace syscalls = sheller::syscalls;
namespace mem_region = sheller::engine::mem_region;

using sheller::EventPreamble;
using sheller::EventTypeId;
using sheller::read_syscall;

using mem_region::RegionRecord;

constexpr std::uint64_t kWritePage = 0x70000000;
constexpr std::uint64_t kWritePage2 = 0x70001000;
constexpr std::uint64_t kUnregisteredPage = 0x71000000;
constexpr std::uint64_t kReadOnlyPage = 0x72000000;
constexpr std::uint64_t kGuardPage = 0x73000000;

constexpr std::uint64_t kEventHandle = 0x5ECB0001;
constexpr std::uint64_t kProcessCopyHandle = 0x5ECD0002;
constexpr std::uint64_t kThreadCopyHandle = 0x5ECD0003;

constexpr std::uint64_t kProcessPseudo32 = 0xFFFFFFFFu;
constexpr std::uint64_t kThreadPseudo32 = 0xFFFFFFFEu;
constexpr std::uint64_t kProcessPseudo64 = ~std::uint64_t{0};
constexpr std::uint64_t kThreadPseudo64 = ~std::uint64_t{1};

// Canary bytes around an output slot: a successful answer writes only the
// slot at the guest pointer width, a refused one writes nothing at all.
constexpr std::uint64_t kSentinel = 0x1122334455667788ULL;

void write_bytes(uc_engine* const uc, const std::uint64_t address,
                 const std::vector<std::uint8_t>& bytes)
{
    ASSERT_EQ(uc_mem_write(uc, address, bytes.data(), bytes.size()), UC_ERR_OK);
}

std::vector<std::uint8_t> read_bytes(uc_engine* const uc, const std::uint64_t address,
                                     const std::size_t size)
{
    std::vector<std::uint8_t> bytes(size, 0);
    EXPECT_EQ(uc_mem_read(uc, address, bytes.data(), size), UC_ERR_OK);
    return bytes;
}

class LoaderBuiltinsTest : public testing::Test {
  protected:
    // Opens the guest engine and maps the fixture pages. The two writable
    // pages track in the ledger; the unregistered page maps only in unicorn
    // (the "mapped but not registered" refusal); the read-only and guard
    // pages track as non-writable.
    void open_engine(const uc_mode mode, const bool two_write_pages = false)
    {
        ASSERT_EQ(uc_open(UC_ARCH_X86, mode, &uc_), UC_ERR_OK);
        unicorn_ = engine::UnicornEngine{uc_};
        state_.guest_mode = mode == UC_MODE_32 ? engine::GuestMode::kX86 : engine::GuestMode::kX64;
        setup_ledger_pages(two_write_pages);
    }

    // The ledger fixture pages shared by both fixtures (registration tests
    // open their own stub-ntdll engine and still need a writable slot).
    void setup_ledger_pages(const bool two_write_pages)
    {
        ASSERT_EQ(uc_mem_map(uc_, kWritePage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
        if (two_write_pages) {
            ASSERT_EQ(uc_mem_map(uc_, kWritePage2, 0x1000, UC_PROT_ALL), UC_ERR_OK);
            regions_.push_back(RegionRecord{kWritePage, 0x2000, 0x04, 0x20000});
        } else {
            regions_.push_back(RegionRecord{kWritePage, 0x1000, 0x04, 0x20000});
        }
        ASSERT_EQ(uc_mem_map(uc_, kUnregisteredPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
        ASSERT_EQ(uc_mem_map(uc_, kReadOnlyPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
        ASSERT_EQ(uc_mem_map(uc_, kGuardPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
        regions_.push_back(RegionRecord{kReadOnlyPage, 0x1000, 0x02, 0x20000});
        // PAGE_GUARD | PAGE_READWRITE: captured, but never guest-writable
        regions_.push_back(RegionRecord{kGuardPage, 0x1000, 0x104, 0x20000});
        ledger_ = std::make_unique<engine::MemWriteLedger>(regions_);
        state_.write_ledger = ledger_.get();
    }

    // Zero-es the 4 bytes before/after a slot through the given width so a
    // partial write is visible; returns the sentinel span's address.
    void arm_sentinels(const std::uint64_t slot, const std::size_t width)
    {
        const std::uint64_t pad = 8;
        write_bytes(uc_, slot - pad, std::vector<std::uint8_t>(pad, 0xAB));
        write_bytes(uc_, slot + width, std::vector<std::uint8_t>(pad, 0xCD));
    }

    void expect_sentinels(const std::uint64_t slot, const std::size_t width)
    {
        const std::uint64_t pad = 8;
        for (const auto byte : read_bytes(uc_, slot - pad, pad)) {
            EXPECT_EQ(byte, 0xAB) << "slot 0x" << std::hex << slot;
        }
        for (const auto byte : read_bytes(uc_, slot + width, pad)) {
            EXPECT_EQ(byte, 0xCD) << "slot 0x" << std::hex << slot;
        }
    }

    syscalls::SyscallFrame frame_for(const std::uint32_t number,
                                     const syscalls::BuiltinHandler builtin)
    {
        state_.policy.set_builtin(number, builtin);
        syscalls::SyscallFrame frame{};
        frame.number = number;
        return frame;
    }

    engine::UnicornEngine unicorn_{nullptr};
    uc_engine* uc_{nullptr};
    engine::SyscallRunState state_{};
    std::vector<RegionRecord> regions_;
    std::unique_ptr<engine::MemWriteLedger> ledger_;
};

// ---- NtCreateEvent --------------------------------------------------------

TEST_F(LoaderBuiltinsTest, CreateEventWritesEightByteHandleOnX64)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x100;
    arm_sentinels(kSlot, 8);
    // A full 8-byte write must overwrite every byte of a dirty slot.
    const std::uint64_t dirty = ~std::uint64_t{0};
    ASSERT_EQ(uc_mem_write(uc_, kSlot, &dirty, sizeof dirty), UC_ERR_OK);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kCreateEvent);
    frame.rcx = kSlot;

    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, frame, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kEventHandle);
    expect_sentinels(kSlot, 8);
}

TEST_F(LoaderBuiltinsTest, CreateEventWritesFourByteHandleOnPe32)
{
    open_engine(UC_MODE_32);
    constexpr std::uint64_t kSlot = kWritePage + 0x100;
    write_bytes(uc_, kSlot - 8, std::vector<std::uint8_t>(8, 0xAB));
    write_bytes(uc_, kSlot + 4, std::vector<std::uint8_t>(8, 0xCD));
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kCreateEvent);
    frame.rcx = kSlot;

    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, frame, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint32_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, static_cast<std::uint32_t>(kEventHandle));
    // The four bytes above the 4-byte slot stay untouched on PE32.
    expect_sentinels(kSlot, 4);
}

TEST_F(LoaderBuiltinsTest, CreateEventRefusesInvalidOutSpan)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x180;
    arm_sentinels(kSlot, 8);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kCreateEvent);

    // Null pointer.
    frame.rcx = 0;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
    // Address-width overflow: the last byte passes the 64-bit space.
    frame.rcx = ~std::uint64_t{0} - 3;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
    // Unmapped span.
    frame.rcx = 0x5FF900000000;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
    // Tail of a mapped page with the next page unmapped: the whole span is
    // refused and none of the mapped bytes are written.
    constexpr std::uint64_t kCrossPage = kWritePage + 0x1000 - 4;
    const std::vector<std::uint8_t> prefix(4, 0xAC);
    write_bytes(uc_, kCrossPage, prefix);
    frame.rcx = kCrossPage;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
    EXPECT_EQ(read_bytes(uc_, kCrossPage, prefix.size()), prefix);
    expect_sentinels(kSlot, 8);
}

TEST_F(LoaderBuiltinsTest, CreateEventRefusesPe32AddressWidthOverflow)
{
    open_engine(UC_MODE_32);
    // Back the in-range bytes of the address: the width check, not a missing
    // mapping, must be what refuses the call.
    const bool mapped = uc_mem_map(uc_, 0xFFFFF000, 0x1000, UC_PROT_ALL) == UC_ERR_OK;
    ASSERT_TRUE(mapped) << "the 32-bit address space must accept the top page";
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kCreateEvent);
    frame.rcx = 0xFFFFFFFEu; // 4 bytes would pass the 32-bit space
    const std::vector<std::uint8_t> prefix{0xAB, 0xCD};
    write_bytes(uc_, frame.rcx, prefix);
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessViolation);
    // The first two bytes of the span are readable; the 4-byte span still
    // crosses the 32-bit limit and is refused by the width rule.
    EXPECT_EQ(read_bytes(uc_, frame.rcx, prefix.size()), prefix);
}

// ---- NtDuplicateObject ----------------------------------------------------

TEST_F(LoaderBuiltinsTest, DuplicateProcessPseudoHandleOnX64)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x200;
    arm_sentinels(kSlot, 8);
    const std::uint64_t dirty = ~std::uint64_t{0};
    ASSERT_EQ(uc_mem_write(uc_, kSlot, &dirty, sizeof dirty), UC_ERR_OK);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kProcessPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    const auto outcome = engine::dispatch_one_syscall(&state_, uc_, frame);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kProcessCopyHandle);
    expect_sentinels(kSlot, 8);
}

TEST_F(LoaderBuiltinsTest, DuplicateThreadPseudoHandleOnX64)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x200;
    arm_sentinels(kSlot, 8);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kThreadPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    const auto outcome = engine::dispatch_one_syscall(&state_, uc_, frame);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kThreadCopyHandle);
    expect_sentinels(kSlot, 8);
}

TEST_F(LoaderBuiltinsTest, DuplicateWritesFourByteHandlesOnPe32)
{
    open_engine(UC_MODE_32);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo32;
    frame.r8 = kProcessPseudo32;

    constexpr std::uint64_t kProcessSlot = kWritePage + 0x240;
    write_bytes(uc_, kProcessSlot - 8, std::vector<std::uint8_t>(8, 0xAB));
    write_bytes(uc_, kProcessSlot + 4, std::vector<std::uint8_t>(8, 0xCD));
    frame.rdx = kProcessPseudo32;
    frame.r9 = kProcessSlot;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status, syscalls::kStatusSuccess);
    std::uint32_t value32 = 0;
    ASSERT_EQ(uc_mem_read(uc_, kProcessSlot, &value32, sizeof value32), UC_ERR_OK);
    EXPECT_EQ(value32, static_cast<std::uint32_t>(kProcessCopyHandle));
    expect_sentinels(kProcessSlot, 4);

    constexpr std::uint64_t kThreadSlot = kWritePage + 0x280;
    write_bytes(uc_, kThreadSlot - 8, std::vector<std::uint8_t>(8, 0xAB));
    write_bytes(uc_, kThreadSlot + 4, std::vector<std::uint8_t>(8, 0xCD));
    frame.rdx = kThreadPseudo32;
    frame.r9 = kThreadSlot;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status, syscalls::kStatusSuccess);
    ASSERT_EQ(uc_mem_read(uc_, kThreadSlot, &value32, sizeof value32), UC_ERR_OK);
    EXPECT_EQ(value32, static_cast<std::uint32_t>(kThreadCopyHandle));
    expect_sentinels(kThreadSlot, 4);
}

// The ledger strips write permission from tracked pages for first-touch
// tracking; uc_mem_write still lands. The write ledger is the authority - a
// registered, granted page answers success although unicorn says read-only.
TEST_F(LoaderBuiltinsTest, DuplicateWritesThroughUnicornStrippedWritePermission)
{
    open_engine(UC_MODE_64);
    ASSERT_EQ(uc_mem_protect(uc_, kWritePage, 0x1000, UC_PROT_READ), UC_ERR_OK);
    constexpr std::uint64_t kSlot = kWritePage + 0x2C0;
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kProcessPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kProcessCopyHandle);
}

// A span crossing two writable pages is one write, not per-page segments.
TEST_F(LoaderBuiltinsTest, DuplicateSucceedsAcrossTwoWritablePages)
{
    open_engine(UC_MODE_64, /*two_write_pages=*/true);
    constexpr std::uint64_t kSlot = kWritePage + 0x1000 - 4; // 8 bytes cross into page 2
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kThreadPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status, syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kThreadCopyHandle);
}

TEST_F(LoaderBuiltinsTest, DuplicateRefusesUnsupportedHandleCombinations)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlot = kWritePage + 0x300;
    arm_sentinels(kSlot, 8);
    const std::uint64_t dirty = 0xA5A5A5A5A5A5A5A5ULL;
    ASSERT_EQ(uc_mem_write(uc_, kSlot, &dirty, sizeof dirty), UC_ERR_OK);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kProcessPseudo64;
    frame.r8 = kProcessPseudo64;
    frame.r9 = kSlot;

    // SourceProcess mismatch.
    frame.rcx = 0x1234;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
              syscalls::kStatusInvalidHandle);
    // TargetProcess mismatch, even with a valid source handle.
    frame.rcx = kProcessPseudo64;
    frame.r8 = 0x1234;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
              syscalls::kStatusInvalidHandle);
    // x64 only-low-32 match: the full-width comparison refuses it.
    frame.r8 = kProcessPseudo64;
    frame.rdx = 0x00000000FFFFFFFFULL;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
              syscalls::kStatusInvalidHandle);
    // Unknown, and the engine-issued section/file handles (stride-8 domains).
    for (const std::uint64_t handle : {0x0ULL, 0x40ULL, 0x5EC70001ULL, 0x5EC90001ULL}) {
        frame.rdx = handle;
        EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
                  syscalls::kStatusInvalidHandle)
            << "handle 0x" << std::hex << handle;
    }
    expect_sentinels(kSlot, 8);
    // The refused calls never touched the target slot itself.
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, dirty);
}

TEST_F(LoaderBuiltinsTest, DuplicateRefusesInvalidOutSpan)
{
    open_engine(UC_MODE_64);
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo64;
    frame.rdx = kProcessPseudo64;
    frame.r8 = kProcessPseudo64;

    const auto expect_av = [&](const std::uint64_t target, const std::size_t readable) {
        const std::vector<std::uint8_t> before(readable, 0xA5);
        if (readable != 0) {
            write_bytes(uc_, target, before);
        }
        frame.r9 = target;
        EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
                  syscalls::kStatusAccessViolation)
            << "target 0x" << std::hex << target;
        if (readable != 0) {
            EXPECT_EQ(read_bytes(uc_, target, readable), before);
        }
    };
    expect_av(0, 0);
    expect_av(~std::uint64_t{0} - 3, 0);
    expect_av(kUnregisteredPage + 0x40, 8);
    expect_av(kReadOnlyPage + 0x40, 8);
    expect_av(kGuardPage + 0x40, 8);
    expect_av(kWritePage + 0x1000 - 4, 4);
}

// ---- NtCreateThreadEx (issue 17: dual-ABI argument parsing) ----------------

// The same builtin serves two ABIs selected by the call site: the synthetic
// contract (kNumberCreateThreadEx: rdx = StartRoutine, r8 = Argument) and a
// call executing inside the guest's ntdll image on the real NtCreateThreadEx
// number (StartRoutine/Argument in stack slots 0/1; rdx = DesiredAccess).
// Issue 17: kernel32!CreateThread lands on the real number with DesiredAccess
// = THREAD_ALL_ACCESS (0x1fffff), which the register-only parse mistook for
// the thread entry. Sample-issued calls on the real number (crafted stubs)
// keep the register contract - the parse every pre-fix corpus was built
// against. The policy layer reads caller_in_ntdll from the frame; the
// engine's dispatch_one_syscall fills it from the module map.
TEST_F(LoaderBuiltinsTest, CreateThreadExSyntheticNumberKeepsRegisterContract)
{
    open_engine(UC_MODE_64);
    auto frame =
        frame_for(syscalls::kNumberCreateThreadEx, syscalls::BuiltinHandler::kCreateThreadEx);
    frame.rcx = kWritePage + 0x100;
    frame.rdx = 0x140000000ULL; // StartRoutine in the synthetic contract
    frame.r8 = 0x5ECB0001ULL;   // Argument

    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, frame, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_TRUE(outcome.thread_create);
    EXPECT_EQ(outcome.thread_start, 0x140000000ULL);
    EXPECT_EQ(outcome.thread_argument, 0x5ECB0001ULL);
    EXPECT_EQ(outcome.thread_handle_ptr, kWritePage + 0x100);
}

TEST_F(LoaderBuiltinsTest, CreateThreadExRealNumberFromNtdllReadsStartRoutineFromTheStack)
{
    open_engine(UC_MODE_64);
    // The issue-17 register layout: DesiredAccess in rdx (never the start
    // address), StartRoutine at [rsp+0x28], Argument at [rsp+0x30], and the
    // syscall executing inside the guest's ntdll image.
    auto frame = frame_for(0xC9, syscalls::BuiltinHandler::kCreateThreadEx);
    frame.caller_in_ntdll = true;
    frame.rcx = kWritePage + 0x100; // ThreadHandle* out
    frame.rdx = 0x1FFFFF;           // DesiredAccess = THREAD_ALL_ACCESS
    frame.r8 = 0;                   // ObjectAttributes
    frame.r9 = ~std::uint64_t{0};   // ProcessHandle = -1
    frame.rsp = kWritePage + 0x800;
    const std::array<std::uint64_t, 5> stack{0x140000000ULL, 0x5ECB0001ULL, 0, 0, 0};
    ASSERT_EQ(uc_mem_write(uc_, frame.rsp + 0x28, stack.data(), sizeof stack), UC_ERR_OK);

    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, frame, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_TRUE(outcome.thread_create);
    EXPECT_EQ(outcome.thread_start, 0x140000000ULL);
    EXPECT_EQ(outcome.thread_argument, 0x5ECB0001ULL);
    EXPECT_EQ(outcome.thread_handle_ptr, kWritePage + 0x100);
}

TEST_F(LoaderBuiltinsTest, CreateThreadExRealNumberFromSampleCodeKeepsRegisterContract)
{
    open_engine(UC_MODE_64);
    // A sample-issued syscall on the real number - the crafted-stub shape
    // every pre-ABI-fix corpus (packed.dll containers included) was built
    // against: StartRoutine rides in rdx, the stack carries no argument
    // window, and the call site is guest code, not ntdll.
    auto frame = frame_for(0xC9, syscalls::BuiltinHandler::kCreateThreadEx);
    frame.caller_in_ntdll = false;
    frame.rcx = kWritePage + 0x100;
    frame.rdx = 0x140000000ULL; // StartRoutine per the register contract
    frame.r8 = 0x5ECB0001ULL;   // Argument
    frame.rsp = 0x5FF900000000; // unmapped: a real-ABI parse would fail here

    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, frame, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_TRUE(outcome.thread_create);
    EXPECT_EQ(outcome.thread_start, 0x140000000ULL);
    EXPECT_EQ(outcome.thread_argument, 0x5ECB0001ULL);
    EXPECT_EQ(outcome.thread_handle_ptr, kWritePage + 0x100);
}

TEST_F(LoaderBuiltinsTest, CreateThreadExRealNumberFailsClosedWhenStackArgsUnreadable)
{
    open_engine(UC_MODE_64);
    auto frame = frame_for(0xC9, syscalls::BuiltinHandler::kCreateThreadEx);
    frame.caller_in_ntdll = true;
    frame.rcx = kWritePage + 0x100;
    frame.rdx = 0x1FFFFF;
    frame.rsp = 0x5FF900000000; // unmapped: no stack-argument span, no thread
    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, frame, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusAccessViolation);
    EXPECT_FALSE(outcome.thread_create);
    EXPECT_EQ(outcome.thread_start, 0U);
    EXPECT_EQ(outcome.thread_argument, 0U);
}

// The x86 int-2E marshalling supplies the arguments out of band; the real-ABI
// branch must take them from the window, not from the (4-byte) guest stack.
TEST_F(LoaderBuiltinsTest, CreateThreadExRealNumberUsesTheMarshalledX86Window)
{
    open_engine(UC_MODE_32);
    std::array<std::uint64_t, syscalls::kFrameStackArgCount> marshalled{0x401000ULL, 0x5ECB0001ULL,
                                                                        0, 0, 0};
    auto frame = frame_for(0xC9, syscalls::BuiltinHandler::kCreateThreadEx);
    frame.caller_in_ntdll = true;
    frame.rcx = kWritePage + 0x100;
    frame.rdx = 0x1FFFFF;
    frame.stack_args = &marshalled;

    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, frame, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_TRUE(outcome.thread_create);
    EXPECT_EQ(outcome.thread_start, 0x401000ULL);
    EXPECT_EQ(outcome.thread_argument, 0x5ECB0001ULL);
    EXPECT_EQ(outcome.thread_handle_ptr, kWritePage + 0x100);
}

// ---- unregistered control -------------------------------------------------

TEST_F(LoaderBuiltinsTest, UnregisteredNumberStillDefaultsToDeny)
{
    open_engine(UC_MODE_64);
    syscalls::SyscallFrame frame{};
    frame.number = 0x9999;
    EXPECT_TRUE(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).rejected);
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, frame, {}).status,
              syscalls::kStatusAccessDenied);
}

TEST_F(LoaderBuiltinsTest, ExistingBuiltinsAnswerUnchanged)
{
    open_engine(UC_MODE_64);
    // kOpenEvent still writes its own constant handle.
    constexpr std::uint64_t kSlot = kWritePage + 0x400;
    auto event_frame = frame_for(0x1234, syscalls::BuiltinHandler::kOpenEvent);
    event_frame.rcx = kSlot;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, event_frame, {}).status,
              syscalls::kStatusSuccess);
    std::uint64_t value = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &value, sizeof value), UC_ERR_OK);
    EXPECT_EQ(value, kEventHandle);

    // kTerminateProcess(NULL) is still the pending answer.
    auto terminate_frame = frame_for(0x1234, syscalls::BuiltinHandler::kTerminateProcess);
    terminate_frame.rcx = 0;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, terminate_frame, {}).status,
              syscalls::kStatusPending);

    // kAccept still succeeds without side effects.
    auto accept_frame = frame_for(0x1234, syscalls::BuiltinHandler::kAccept);
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, accept_frame, {}).status,
              syscalls::kStatusSuccess);
}

TEST_F(LoaderBuiltinsTest, X64StackArgumentsKeepTheirOriginalSlotAndWidth)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kPageEnd = kWritePage + 0x1000;
    const std::uint64_t base = 0x80000000;
    const std::uint64_t size = 0x2000;
    ASSERT_EQ(uc_mem_write(uc_, kWritePage, &base, sizeof base), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(uc_, kWritePage + 8, &size, sizeof size), UC_ERR_OK);

    auto alloc = frame_for(0x1234, syscalls::BuiltinHandler::kAllocateMemory);
    alloc.rdx = kWritePage;
    alloc.r9 = kWritePage + 8;
    alloc.rsp = kPageEnd - 4 - 0x30;
    const std::uint32_t allocation_type = 0x3000;
    const std::uint32_t protection = 0x20;
    ASSERT_EQ(uc_mem_write(uc_, alloc.rsp + 0x28, &allocation_type, sizeof allocation_type),
              UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(uc_, alloc.rsp + 0x30, &protection, sizeof protection), UC_ERR_OK);
    const auto outcome = syscalls::dispatch_syscall(state_.policy, uc_, alloc, {});
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_EQ(outcome.alloc_protection, protection);

    auto protect = frame_for(0x1235, syscalls::BuiltinHandler::kProtectVirtualMemory);
    protect.rdx = kWritePage;
    protect.r8 = kWritePage + 8;
    protect.r9 = protection;
    protect.rsp = kPageEnd - 8 - 0x28;
    const std::uint64_t old_protect = kWritePage + 0x100;
    ASSERT_EQ(uc_mem_write(uc_, protect.rsp + 0x28, &old_protect, sizeof old_protect), UC_ERR_OK);
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, protect, {}).status,
              syscalls::kStatusSuccess);
    EXPECT_EQ(read_bytes(uc_, old_protect, 4), (std::vector<std::uint8_t>{0x20, 0, 0, 0}));
    ++protect.rsp;
    EXPECT_EQ(syscalls::dispatch_syscall(state_.policy, uc_, protect, {}).status,
              syscalls::kStatusAccessViolation);

    auto read = frame_for(0x1236, syscalls::BuiltinHandler::kReadFile);
    read.rcx = engine::kFileHandleBase;
    const auto slots = kPageEnd - 24;
    read.rsp = slots - 0x28;
    const std::uint64_t caller_iosb = kWritePage + 0x200;
    const std::uint64_t buffer = kWritePage + 0x300;
    const std::array<std::uint64_t, 3> arguments{caller_iosb, buffer, 12};
    ASSERT_EQ(uc_mem_write(uc_, slots, arguments.data(), sizeof arguments), UC_ERR_OK);
    const std::vector<std::uint8_t> content{0xA1, 0xB2, 0xC3};
    const std::vector<std::uint8_t> canary(16, 0xA5);
    write_bytes(uc_, caller_iosb, canary);
    state_.files.push_back({.content = content});
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, read).status, syscalls::kStatusSuccess);
    EXPECT_EQ(read_bytes(uc_, buffer, content.size()), content);
    EXPECT_EQ(read_bytes(uc_, caller_iosb, canary.size()), canary);
    const std::array<std::uint64_t, 3> expected{0, content.size(), arguments[2]};
    std::array<std::uint64_t, 3> after{};
    ASSERT_EQ(uc_mem_read(uc_, slots, after.data(), sizeof after), UC_ERR_OK);
    EXPECT_EQ(after, expected);
}

// ---- file retention budget and release on close ---------------------------

// NtClose releases a file object's retained bytes: the budget drops back, the
// content is gone, and a later read of the closed handle answers
// INVALID_HANDLE instead of the old bytes. The slot is not erased, so the
// handle identity (base + index*stride) is stable - a capture's handle numbers
// do not shift under a close/open sequence.
TEST_F(LoaderBuiltinsTest, CloseReleasesRetainedBytesAndInvalidatesTheHandle)
{
    open_engine(UC_MODE_64);
    const std::vector<std::uint8_t> content(0x400, 0x5A);
    state_.files.push_back({.content = content});
    state_.retained_file_bytes = content.size();
    const std::uint64_t handle = engine::kFileHandleBase;

    auto close = frame_for(0x1235, syscalls::BuiltinHandler::kClose);
    close.rcx = handle;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, close).status, syscalls::kStatusSuccess);
    EXPECT_EQ(state_.retained_file_bytes, 0U);
    EXPECT_TRUE(state_.files.front().closed);
    EXPECT_TRUE(state_.files.front().content.empty());

    // A read of the closed handle is refused, and the sink slot is untouched.
    constexpr std::uint64_t kPageEnd = kWritePage + 0x1000;
    const auto slots = kPageEnd - 24;
    auto read = frame_for(0x1236, syscalls::BuiltinHandler::kReadFile);
    read.rcx = handle;
    read.rsp = slots - 0x28;
    const std::uint64_t caller_iosb = kWritePage + 0x200;
    const std::uint64_t buffer = kWritePage + 0x300;
    const std::array<std::uint64_t, 3> arguments{caller_iosb, buffer, 16};
    ASSERT_EQ(uc_mem_write(uc_, slots, arguments.data(), sizeof arguments), UC_ERR_OK);
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, read).status,
              syscalls::kStatusInvalidHandle);
}

// Double close is idempotent: the second close does not drive the budget
// negative or re-release anything.
TEST_F(LoaderBuiltinsTest, CloseIsIdempotent)
{
    open_engine(UC_MODE_64);
    const std::vector<std::uint8_t> content(0x100, 0x11);
    state_.files.push_back({.content = content});
    state_.retained_file_bytes = content.size();

    auto close = frame_for(0x1235, syscalls::BuiltinHandler::kClose);
    close.rcx = engine::kFileHandleBase;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, close).status, syscalls::kStatusSuccess);
    EXPECT_EQ(state_.retained_file_bytes, 0U);
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, close).status, syscalls::kStatusSuccess);
    EXPECT_EQ(state_.retained_file_bytes, 0U);
}

// The per-run retention budget bounds the SUM across opens, not just one file:
// with a small budget forced, an open whose bytes would exceed it is refused
// with NO_MEMORY before anything is retained, while an open that fits is
// served. This is the property a per-file cap cannot give (open in a loop).
TEST_F(LoaderBuiltinsTest, OpenPastTheRetentionBudgetIsRefusedBeforeRetaining)
{
    open_engine(UC_MODE_64);
    // A real host file the resolver can serve: an absolute path, no directory
    // mode, so no system-directory refusal.
    const auto dir = std::filesystem::temp_directory_path() / "sheller_retention_budget_test";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const auto file_path = dir / "payload.bin";
    {
        std::ofstream out(file_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out);
        const std::vector<char> fill(0x2000, 'B');
        out.write(fill.data(), static_cast<std::streamsize>(fill.size()));
    }
    // Simulate an already-retained total one page under the budget so this
    // 8 KiB open cannot fit.
    state_.retained_file_bytes = engine::kMaxRetainedFileBytes - 0x1000;

    // Build the UTF-16 form from the native string byte by byte rather than
    // path::u16string(): libstdc++'s u16string() converts through the locale
    // and can throw, which a test targeting a build with exceptions disabled
    // must not rely on. A temp path is ASCII, so widening each byte is exact.
    const std::string native = file_path.string();
    std::u16string wide;
    wide.reserve(native.size());
    for (const char c : native) {
        wide.push_back(static_cast<char16_t>(static_cast<unsigned char>(c)));
    }
    const std::uint64_t path_len_bytes = static_cast<std::uint64_t>(wide.size() * 2);
    const std::uint64_t name_page = kWritePage + 0x400;
    const std::uint64_t objattr = kWritePage + 0x300;
    const std::uint64_t name_struct = kWritePage + 0x320;
    ASSERT_EQ(uc_mem_write(uc_, name_page, wide.data(), wide.size() * sizeof(char16_t)), UC_ERR_OK);
    std::array<std::uint8_t, 24> obj{};
    std::memcpy(obj.data() + 0x10, &name_struct, sizeof name_struct);
    ASSERT_EQ(uc_mem_write(uc_, objattr, obj.data(), obj.size()), UC_ERR_OK);
    std::array<std::uint8_t, 16> us{};
    const auto len16 = static_cast<std::uint16_t>(path_len_bytes);
    std::memcpy(us.data(), &len16, sizeof len16);
    std::memcpy(us.data() + 8, &name_page, sizeof name_page);
    ASSERT_EQ(uc_mem_write(uc_, name_struct, us.data(), us.size()), UC_ERR_OK);

    auto create = frame_for(0x1237, syscalls::BuiltinHandler::kCreateFile);
    create.rcx = kWritePage + 0x200; // *FileHandle
    create.r9 = kWritePage + 0x240;  // IoStatusBlock
    create.r8 = objattr;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, create).status, syscalls::kStatusNoMemory);
    EXPECT_EQ(state_.retained_file_bytes, engine::kMaxRetainedFileBytes - 0x1000);
    EXPECT_TRUE(state_.files.empty());

    std::filesystem::remove_all(dir, ec);
}

// ---- production registration path -----------------------------------------

constexpr std::uint64_t kStubNtdllBase = 0x7FF800000000;
constexpr std::uint64_t kPe32NtdllBase = 0x50000000;
constexpr std::uint64_t kStubPage = engine::kLoaderWow64StubBase;
constexpr std::size_t kStubNtdllSize = 0x4000;

// A minimal mapped PE with callable x64 and WOW64 ntdll stub shapes.
std::vector<std::uint8_t>
build_stub_ntdll(const std::vector<std::pair<std::string, std::uint32_t>>& exports,
                 const bool pe32 = false, const std::uint64_t stub_page = kStubPage)
{
    std::vector<std::uint8_t> image(kStubNtdllSize, 0);
    const auto put_u16 = [&image](const std::uint64_t at, const std::uint16_t value) {
        std::memcpy(image.data() + at, &value, sizeof value);
    };
    const auto put_u32 = [&image](const std::uint64_t at, const std::uint32_t value) {
        std::memcpy(image.data() + at, &value, sizeof value);
    };
    image[0] = 'M';
    image[1] = 'Z';
    put_u32(0x3C, 0x40);
    put_u32(0x40, 0x00004550);
    put_u16(0x46, 1);
    put_u16(0x54, pe32 ? 224 : 240);
    constexpr std::uint64_t kOptional = 0x58;
    put_u16(kOptional, pe32 ? 0x10B : 0x20B);
    const auto directories = kOptional + (pe32 ? 0x60 : 0x70);
    put_u32(directories, 0x2000);
    put_u32(directories + 4, 0x100);

    constexpr std::uint64_t kDir = 0x2000;
    const auto count = static_cast<std::uint32_t>(exports.size());
    put_u32(kDir + 0x0C, 0x240); // Name RVA (dll name, unused by the walk)
    put_u32(kDir + 0x10, 1);     // OrdinalBase
    put_u32(kDir + 0x14, count); // NumberOfFunctions
    put_u32(kDir + 0x18, count); // NumberOfNames
    put_u32(kDir + 0x1C, 0x150); // AddressOfFunctions
    put_u32(kDir + 0x20, 0x180); // AddressOfNames
    put_u32(kDir + 0x24, 0x1C0); // AddressOfNameOrdinals

    for (std::uint32_t i = 0; i < count; ++i) {
        const auto stub_rva = static_cast<std::uint32_t>(0x3000 + i * 0x20);
        put_u32(0x150 + 4ULL * i, stub_rva);
        put_u32(0x180 + 4ULL * i, static_cast<std::uint32_t>(0x240 + i * 0x20));
        put_u16(0x1C0 + 2ULL * i, static_cast<std::uint16_t>(i));
        std::memcpy(image.data() + 0x240 + i * 0x20, exports[i].first.data(),
                    exports[i].first.size());
        if (pe32) {
            const std::uint8_t stub[]{0xB8, 0, 0, 0, 0, 0xBA, 0, 0, 0, 0, 0xFF, 0xD2, 0xC3};
            std::memcpy(image.data() + stub_rva, stub, sizeof stub);
            put_u32(stub_rva + 1, exports[i].second);
            put_u32(stub_rva + 6, static_cast<std::uint32_t>(stub_page));
        } else {
            const std::uint8_t stub[]{0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3};
            std::memcpy(image.data() + stub_rva, stub, sizeof stub);
            put_u32(stub_rva + 4, exports[i].second);
        }
    }
    return image;
}

syscalls::SyscallNumberEntry number_entry(const std::string_view name, const std::uint32_t number)
{
    syscalls::SyscallNumberEntry entry;
    entry.number = number;
    const auto name_bytes =
        name.size() < entry.name.size() - 1 ? name.size() : entry.name.size() - 1;
    std::memcpy(entry.name.data(), name.data(), name_bytes);
    return entry;
}

class LoaderBuiltinsRegistrationTest : public LoaderBuiltinsTest {
  protected:
    // stub_page is where the x86 stubs' `mov edx, stub_page; call edx` lands
    // and where this fixture maps the transition page. The run-state record
    // stays the caller's: the default leaves it empty (the legacy fixed
    // address is the transition reference), a relocated page must be
    // recorded by the test.
    void load_stub_ntdll(const std::vector<std::pair<std::string, std::uint32_t>>& exports,
                         const uc_mode mode = UC_MODE_64, const std::uint64_t stub_page = kStubPage)
    {
        open_engine(mode);
        const bool pe32 = mode == UC_MODE_32;
        ntdll_base_ = pe32 ? kPe32NtdllBase : kStubNtdllBase;
        ASSERT_EQ(uc_mem_map(uc_, ntdll_base_, kStubNtdllSize, UC_PROT_ALL), UC_ERR_OK);
        const auto image = build_stub_ntdll(exports, pe32, stub_page);
        ASSERT_EQ(uc_mem_write(uc_, ntdll_base_, image.data(), image.size()), UC_ERR_OK);
        const auto resolved = syscalls::enumerate_ntdll_syscalls(uc_, ntdll_base_);
        ASSERT_EQ(resolved.size(), exports.size());
        engine::commit_deferred_name_builtins(state_.policy, resolved);

        // Positional aggregate init (the map has no default constructor);
        // the remaining members carry their own defaults.
        std::vector<mem_region::ModuleImage> no_images{};
        std::vector<mem_region::RegionRecord> no_regions{};
        engine::PreparedGuest guest{engine::UnicornEngine{std::move(unicorn_)},
                                    pe32 ? engine::GuestMode::kX86 : engine::GuestMode::kX64,
                                    {},
                                    mem_region::MemRegionMap{no_images, no_regions},
                                    std::move(no_images),
                                    std::move(no_regions)};
        mem_region::ModuleRecord ntdll{.base = ntdll_base_, .size = kStubNtdllSize};
        std::memcpy(ntdll.name.data(), "ntdll", sizeof "ntdll");
        guest.loader_modules.push_back(ntdll);
        state_.syscall_names = engine::snapshot_guest_facts(guest).syscall_names;
        unicorn_ = std::move(guest.unicorn);

        if (pe32) {
            ASSERT_EQ(uc_mem_map(uc_, stub_page, 0x1000, UC_PROT_ALL), UC_ERR_OK);
            write_bytes(uc_, stub_page, {0xCD, 0x2E, 0xC3});
            ASSERT_EQ(uc_hook_add(uc_, &hook_, UC_HOOK_INTR,
                                  reinterpret_cast<void*>(engine::on_intr_callback), &state_, 1, 0),
                      UC_ERR_OK);
        } else {
            ASSERT_EQ(uc_hook_add(uc_, &hook_, UC_HOOK_INSN,
                                  reinterpret_cast<void*>(engine::on_syscall_callback), &state_, 1,
                                  0, UC_X86_INS_SYSCALL),
                      UC_ERR_OK);
        }
        state_.event_sink = [this](EventTypeId type, const EventPreamble&,
                                   const std::span<const std::uint8_t> payload) {
            if (type == EventTypeId::kSyscall) {
                events_.emplace_back(payload.begin(), payload.end());
            }
        };
    }

    void execute_stub(const std::string_view name, const std::uint32_t expected_status)
    {
        SCOPED_TRACE(name);
        const auto address = syscalls::resolve_export(uc_, ntdll_base_, name);
        ASSERT_TRUE(address.has_value());
        const auto previous = events_.size();
        const bool pe32 = state_.guest_mode == engine::GuestMode::kX86;
        ASSERT_EQ(uc_emu_start(uc_, *address, *address + (pe32 ? 12 : 10), 0, 8), UC_ERR_OK);
        std::uint32_t status = 0;
        ASSERT_EQ(uc_reg_read(uc_, UC_X86_REG_EAX, &status), UC_ERR_OK);
        EXPECT_EQ(status, expected_status);
        ASSERT_EQ(events_.size(), previous + 1);
        const auto event = read_syscall(events_.back());
        ASSERT_TRUE(event.has_value());
        EXPECT_EQ(event->fields.status, expected_status);
        const auto named = state_.syscall_names.find(event->fields.number);
        ASSERT_NE(named, state_.syscall_names.end());
        EXPECT_EQ(named->second, name);
    }

    void expect_stack_parameters(std::initializer_list<std::uint64_t> expected)
    {
        ASSERT_FALSE(events_.empty());
        const auto event = read_syscall(events_.back());
        ASSERT_TRUE(event.has_value());
        EXPECT_EQ(event->fields.flags & sheller::kEventFlagRaw, 0U);
        std::size_t cursor = 0;
        for (int i = 0; i < 4; ++i) {
            ASSERT_TRUE(sheller::read_param_record(event->records, cursor).has_value());
        }
        for (const auto value : expected) {
            const auto param = sheller::read_param_record(event->records, cursor);
            ASSERT_TRUE(param.has_value());
            EXPECT_EQ(param->kind, sheller::ParamKind::kU64);
            ASSERT_EQ(param->bytes.size(), 8U);
            EXPECT_EQ(sheller::le::load_le64(param->bytes.data()), value);
        }
    }

    void set_transition_args(const std::span<const std::uint32_t> args)
    {
        // The stub's call supplies the other return address in the ESP ABI.
        const std::uint32_t esp = static_cast<std::uint32_t>(kWritePage + 0x800);
        ASSERT_EQ(uc_mem_write(uc_, esp + 4, args.data(), args.size_bytes()), UC_ERR_OK);
        ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_ESP, &esp), UC_ERR_OK);
    }

    // The three stub calls the wow64 shape is pinned with, against the stub
    // page at `stub_page`: the transition identity (rip = page + 2), the ESP
    // argument convention, the stack-parameter records, and the argument
    // window the dispatch never writes.
    void exercise_wow64_stubs(const std::uint64_t stub_page)
    {
        constexpr std::uint32_t kSlot = static_cast<std::uint32_t>(kWritePage + 0x100);
        constexpr std::uint32_t kBuffer = static_cast<std::uint32_t>(kWritePage + 0x200);
        const std::uint64_t kWindow = stub_page + 0x40;
        const auto window_before = read_bytes(uc_, kWindow, 0x28);

        set_transition_args(
            std::array<std::uint32_t, 7>{0xFFFFFFFFU, 0xFFFFFFFEU, 0xFFFFFFFFU, kSlot, 1, 2, 3});
        execute_stub("NtDuplicateObject", syscalls::kStatusSuccess);
        EXPECT_EQ(read_bytes(uc_, kSlot, 4), (std::vector<std::uint8_t>{3, 0, 0xCD, 0x5E}));

        state_.policy.set_builtin(0x441, syscalls::BuiltinHandler::kQueryVirtualMemory);
        set_transition_args(std::array<std::uint32_t, 6>{
            0xFFFFFFFFU, static_cast<std::uint32_t>(kWritePage), 0, kBuffer, 0x1C, kSlot});
        execute_stub("NtQueryVirtualMemory", syscalls::kStatusSuccess);
        EXPECT_EQ(read_bytes(uc_, kSlot, 4), (std::vector<std::uint8_t>{0x1C, 0, 0, 0}));
        expect_stack_parameters({0x1C, kSlot});
        EXPECT_EQ(read_bytes(uc_, kWindow, 0x28), window_before);

        set_transition_args(std::array<std::uint32_t, 6>{
            0xFFFFFFFFU, static_cast<std::uint32_t>(kWritePage), 0x0E, kBuffer, 0x18, kSlot});
        execute_stub("NtQueryVirtualMemory", syscalls::kStatusSuccess);
        EXPECT_EQ(read_bytes(uc_, kSlot, 8),
                  (std::vector<std::uint8_t>{0x18, 0, 0, 0, 0, 0, 0, 0}));
        expect_stack_parameters({0x18, kSlot});

        state_.policy.set_builtin(0x442, syscalls::BuiltinHandler::kReadFile);
        const std::vector<std::uint8_t> content{0xAB, 0xCD, 0xEF};
        state_.files.push_back({.content = content});
        const std::vector<std::uint8_t> dirty_window(0x28, 0xA5);
        write_bytes(uc_, kWindow, dirty_window);
        set_transition_args(
            std::array<std::uint32_t, 9>{static_cast<std::uint32_t>(engine::kFileHandleBase), 0, 0,
                                         0, kSlot, kBuffer, 12, 0x12345678, 0x87654321});
        execute_stub("NtReadFile", syscalls::kStatusSuccess);
        EXPECT_EQ(read_bytes(uc_, kBuffer, content.size()), content);
        EXPECT_EQ(read_bytes(uc_, kSlot, 4), (std::vector<std::uint8_t>{0x18, 0, 0, 0}));
        auto expected_window = dirty_window;
        sheller::le::store_le32(expected_window.data(), syscalls::kStatusSuccess);
        sheller::le::store_le64(expected_window.data() + 8, content.size());
        EXPECT_EQ(read_bytes(uc_, kWindow, 0x28), expected_window);
        // The ninth argument was never marshalled; the old emitter recorded the
        // page word there, and the host window keeps that historical value.
        expect_stack_parameters({0, 3, 12, 0x12345678, 0xA5A5A5A5A5A5A5A5ULL});
    }

    std::uint64_t ntdll_base_{};
    uc_hook hook_{};
    std::vector<std::vector<std::uint8_t>> events_;
};

TEST_F(LoaderBuiltinsRegistrationTest, X64StubsEmitResolvedNamesAndFinalStatus)
{
    load_stub_ntdll({{"NtCreateEvent", 0x348},
                     {"NtDuplicateObject", 0x33C},
                     {"NtProtectVirtualMemory", 0x350}});
    EXPECT_EQ(state_.policy.entry_for(0x348).builtin, syscalls::BuiltinHandler::kCreateEvent);
    EXPECT_EQ(state_.policy.entry_for(0x33C).builtin, syscalls::BuiltinHandler::kDuplicateObject);
    const std::uint64_t slot = kWritePage + 0x500;
    const std::uint64_t rsp = kWritePage + 0x800;
    ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_RSP, &rsp), UC_ERR_OK);
    ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_RCX, &slot), UC_ERR_OK);
    execute_stub("NtCreateEvent", syscalls::kStatusSuccess);

    ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_RCX, &kProcessPseudo64), UC_ERR_OK);
    ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_RDX, &kThreadPseudo64), UC_ERR_OK);
    ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_R8, &kProcessPseudo64), UC_ERR_OK);
    ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_R9, &slot), UC_ERR_OK);
    execute_stub("NtDuplicateObject", syscalls::kStatusSuccess);

    // The loader additions use the raw event tier. An existing typed syscall
    // verifies the same x64 hook and name map also decode a stack parameter.
    state_.policy.set_builtin(0x350, syscalls::BuiltinHandler::kProtectVirtualMemory);
    const std::uint64_t base_pointer = kWritePage + 0x600;
    const std::uint64_t size_pointer = base_pointer + 8;
    const std::uint64_t size = 0x1000;
    const std::uint64_t protection = 4;
    ASSERT_EQ(uc_mem_write(uc_, base_pointer, &kWritePage, sizeof kWritePage), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(uc_, size_pointer, &size, sizeof size), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(uc_, rsp + 0x28, &slot, sizeof slot), UC_ERR_OK);
    ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_RDX, &base_pointer), UC_ERR_OK);
    ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_R8, &size_pointer), UC_ERR_OK);
    ASSERT_EQ(uc_reg_write(uc_, UC_X86_REG_R9, &protection), UC_ERR_OK);
    execute_stub("NtProtectVirtualMemory", syscalls::kStatusSuccess);
    expect_stack_parameters({slot});
}

TEST_F(LoaderBuiltinsRegistrationTest, Wow64StubsUseEspAndPreserveStackParameterRecords)
{
    load_stub_ntdll(
        {{"NtDuplicateObject", 0x440}, {"NtQueryVirtualMemory", 0x441}, {"NtReadFile", 0x442}},
        UC_MODE_32);
    exercise_wow64_stubs(kStubPage);
}

TEST_F(LoaderBuiltinsRegistrationTest, AWow64StubOnARelocatedPageTransitionsThere)
{
    // The selected transition page sits below the fixed address and the fixed
    // address is never mapped: the transition identity, the argument window,
    // the stack-parameter records and the reservation all follow the record.
    constexpr std::uint64_t kRelocated = kStubPage - 0x3000;
    load_stub_ntdll(
        {{"NtDuplicateObject", 0x440}, {"NtQueryVirtualMemory", 0x441}, {"NtReadFile", 0x442}},
        UC_MODE_32, kRelocated);
    state_.wow64_stub_page = engine::Wow64StubPage{kRelocated, true};
    std::uint8_t probe = 0;
    EXPECT_NE(uc_mem_read(uc_, kStubPage, &probe, sizeof probe), UC_ERR_OK)
        << "the fixed address must stay unmapped in this world";
    exercise_wow64_stubs(kRelocated);
    // The page's own bytes do not depend on its address: the stub is intact
    // and the window holds what the fixed page's run leaves (the helper's
    // own expectation): the dirty pattern, the read's status, the byte count.
    EXPECT_EQ(read_bytes(uc_, kRelocated, 3), (std::vector<std::uint8_t>{0xCD, 0x2E, 0xC3}));
    std::vector<std::uint8_t> expected_window(0x28, 0xA5);
    sheller::le::store_le32(expected_window.data(), syscalls::kStatusSuccess);
    sheller::le::store_le64(expected_window.data() + 8, 3);
    EXPECT_EQ(read_bytes(uc_, kRelocated + 0x40, 0x28), expected_window);
    // The reservation is the relocated page's: a handle target inside it is
    // refused, exactly as the fixed page's is when it is the selected page.
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo32;
    frame.rdx = kProcessPseudo32;
    frame.r8 = kProcessPseudo32;
    frame.r9 = kRelocated + 0x800;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
              syscalls::kStatusAccessViolation);
}

TEST_F(LoaderBuiltinsRegistrationTest, OccupiedNumberKeepsExistingPolicy)
{
    state_.policy.set_builtin(0x48, syscalls::BuiltinHandler::kAccept);
    engine::commit_deferred_name_builtins(state_.policy, std::vector{syscalls::SyscallNumberEntry{
                                                             number_entry("NtCreateEvent", 0x48)}});
    EXPECT_EQ(state_.policy.entry_for(0x48).builtin, syscalls::BuiltinHandler::kAccept);
}

TEST_F(LoaderBuiltinsRegistrationTest, SharedNumberSkipsBothNewBindings)
{
    const std::vector<syscalls::SyscallNumberEntry> resolved{
        number_entry("NtCreateEvent", 0x50), number_entry("NtDuplicateObject", 0x50)};
    engine::commit_deferred_name_builtins(state_.policy, resolved);
    EXPECT_FALSE(state_.policy.contains(0x50));
    EXPECT_EQ(state_.policy.entry_for(0x50).kind, syscalls::EntryKind::kReject);
}

TEST_F(LoaderBuiltinsRegistrationTest, OtherNtNameOnTheNumberSkipsTheNewBinding)
{
    const std::vector<syscalls::SyscallNumberEntry> resolved{
        number_entry("NtCreateEvent", 0x60), number_entry("NtSomeOtherThing", 0x60)};
    engine::commit_deferred_name_builtins(state_.policy, resolved);
    EXPECT_FALSE(state_.policy.contains(0x60));
    EXPECT_EQ(state_.policy.entry_for(0x60).kind, syscalls::EntryKind::kReject);
}

// ---- reservation gating ---------------------------------------------------

TEST_F(LoaderBuiltinsTest, ReservedPageRefusalFollowsTheSelectedStubPage)
{
    open_engine(UC_MODE_32);
    // Three ordinary pages around the fixed address: whichever of them the
    // record selects is the reserved one.
    ASSERT_EQ(uc_mem_map(uc_, kStubPage - 0x1000, 0x3000, UC_PROT_ALL), UC_ERR_OK);
    regions_.push_back(RegionRecord{kStubPage - 0x1000, 0x3000, 0x04, 0x20000});
    ledger_ = std::make_unique<engine::MemWriteLedger>(regions_);
    state_.write_ledger = ledger_.get();
    // Table reattachment may set loader_route with ordinary memory here; only
    // the recorded page reserves an address.
    state_.loader_route = true;
    auto frame = frame_for(0x1234, syscalls::BuiltinHandler::kDuplicateObject);
    frame.rcx = kProcessPseudo32;
    frame.rdx = kProcessPseudo32;
    frame.r8 = kProcessPseudo32;
    const auto dispatch = [&] { return engine::dispatch_one_syscall(&state_, uc_, frame).status; };
    for (const auto target : {kStubPage + 0x800, kStubPage - 2}) {
        frame.r9 = target;
        // No selected page: ordinary memory everywhere.
        state_.wow64_stub_page = std::nullopt;
        EXPECT_EQ(dispatch(), syscalls::kStatusSuccess);

        const std::vector<std::uint8_t> before(4, 0xAB);
        write_bytes(uc_, target, before);
        // The fixed address selected: the span inside the page and the span
        // reaching into it from below are both refused, and nothing is written.
        state_.wow64_stub_page = engine::Wow64StubPage{kStubPage, true};
        EXPECT_EQ(dispatch(), syscalls::kStatusAccessViolation);
        EXPECT_EQ(read_bytes(uc_, target, before.size()), before);
    }
    // A relocated page reserves its own address, not the fixed one: the span
    // inside the fixed page is ordinary memory again, and the spans that
    // touch the selected page (one page above) are refused.
    state_.wow64_stub_page = engine::Wow64StubPage{kStubPage + 0x1000, true};
    frame.r9 = kStubPage + 0x800;
    EXPECT_EQ(dispatch(), syscalls::kStatusSuccess);
    for (const auto target : {kStubPage + 0x1800, kStubPage + 0x1000 - 2}) {
        frame.r9 = target;
        EXPECT_EQ(dispatch(), syscalls::kStatusAccessViolation);
    }
    // The origin does not matter: a page the captured world already carried
    // seeded (reused as-is, not mapped by the engine) reserves exactly like the
    // 32-bit loader route's mapped fixed page.
    frame.r9 = kStubPage + 0x800;
    state_.wow64_stub_page = engine::Wow64StubPage{kStubPage, false};
    EXPECT_EQ(dispatch(), syscalls::kStatusAccessViolation);
}

// ---- x86 int-2E marshalling ----------------------------------------------

TEST_F(LoaderBuiltinsTest, Int2eDispatchNeverWidensIntoGuestMemory)
{
    open_engine(UC_MODE_32);
    ASSERT_EQ(uc_mem_map(uc_, kStubPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    constexpr std::uint64_t kWindow = kStubPage + 0x40;
    auto window_before = read_bytes(uc_, kWindow, 0x20);

    // The argument block the int-2E convention points edx at: four real
    // arguments plus four nonzero stack-class arguments the old code widened
    // into the stub page before dispatch.
    constexpr std::uint64_t kArgs = kWritePage + 0x800;
    constexpr std::uint64_t kSlot = kWritePage + 0x100;
    const std::array<std::uint32_t, 8> args{
        0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, static_cast<std::uint32_t>(kSlot),
        0x11111111U, 0x22222222U, 0x33333333U, 0x44444444U};
    ASSERT_EQ(uc_mem_write(uc_, kArgs, args.data(), sizeof args), UC_ERR_OK);
    state_.policy.set_builtin(0x3C, syscalls::BuiltinHandler::kDuplicateObject);
    std::vector<std::vector<std::uint8_t>> events;
    state_.event_sink = [&events](EventTypeId type, const EventPreamble&,
                                  const std::span<const std::uint8_t> payload) {
        if (type == EventTypeId::kSyscall) {
            events.emplace_back(payload.begin(), payload.end());
        }
    };
    const auto invoke = [&] {
        std::uint32_t eax = 0x3C;
        std::uint32_t edx = static_cast<std::uint32_t>(kArgs);
        std::uint32_t eip = static_cast<std::uint32_t>(kWritePage + 0x900);
        std::uint32_t esp = static_cast<std::uint32_t>(kWritePage + 0xA00);
        EXPECT_EQ(uc_reg_write(uc_, UC_X86_REG_EAX, &eax), UC_ERR_OK);
        EXPECT_EQ(uc_reg_write(uc_, UC_X86_REG_EDX, &edx), UC_ERR_OK);
        EXPECT_EQ(uc_reg_write(uc_, UC_X86_REG_EIP, &eip), UC_ERR_OK);
        EXPECT_EQ(uc_reg_write(uc_, UC_X86_REG_ESP, &esp), UC_ERR_OK);
        engine::on_intr_callback(uc_, 0x2E, &state_);
        std::uint32_t status = 0;
        EXPECT_EQ(uc_reg_read(uc_, UC_X86_REG_EAX, &status), UC_ERR_OK);
        return status;
    };

    // Dirty the page's ninth slot first: the old marshaller wrote only four
    // slots, so the old emitter recorded this page word. The host window seeds
    // it, keeping the completion record identical.
    const std::uint64_t dirty_ninth = 0xA5A5A5A5A5A5A5A5ULL;
    ASSERT_EQ(uc_mem_write(uc_, kWindow + 4 * 8, &dirty_ninth, sizeof dirty_ninth), UC_ERR_OK);
    window_before = read_bytes(uc_, kWindow, 0x20 + 8);
    EXPECT_EQ(invoke(), syscalls::kStatusSuccess);
    std::uint32_t written = 0;
    ASSERT_EQ(uc_mem_read(uc_, kSlot, &written, sizeof written), UC_ERR_OK);
    EXPECT_EQ(written, static_cast<std::uint32_t>(kProcessCopyHandle));
    ASSERT_EQ(events.size(), 1U);
    EXPECT_EQ(read_syscall(events.back())->fields.status, syscalls::kStatusSuccess);
    // The widening window is untouched: the args ride the frame, not guest
    // memory.
    EXPECT_EQ(read_bytes(uc_, kWindow, 0x28), window_before);

    // Ninth argument: map the number to a ten-parameter name so the decoded
    // tier emits it. The old emitter read the page's ninth slot (the
    // marshaller never wrote it); the host window seeds that word, so the
    // record keeps the historical value. The page itself stays untouched.
    state_.syscall_names[0x3C] = "NtMapViewOfSection";
    state_.policy.set_builtin(0x3C, syscalls::BuiltinHandler::kMapViewOfSection);
    (void)invoke();
    ASSERT_EQ(events.size(), 2U);
    {
        std::array<std::uint8_t, 8> dirty{};
        for (int byte = 0; byte < 8; ++byte) {
            dirty[static_cast<std::size_t>(byte)] =
                static_cast<std::uint8_t>(dirty_ninth >> (8 * byte));
        }
        const auto& payload = events.back();
        EXPECT_NE(std::search(payload.begin(), payload.end(), dirty.begin(), dirty.end()),
                  payload.end());
    }
    state_.syscall_names.erase(0x3C);
    state_.policy.set_builtin(0x3C, syscalls::BuiltinHandler::kDuplicateObject);

    // Refusal through the same path: an out-span inside the reserved stub
    // page answers ACCESS_VIOLATION and leaves every byte of the window (the
    // refused span) as it was.
    state_.wow64_stub_page = engine::Wow64StubPage{kStubPage, true};
    const std::uint32_t window_slot = static_cast<std::uint32_t>(kWindow + 0x10);
    ASSERT_EQ(uc_mem_write(uc_, kArgs + 12, &window_slot, sizeof window_slot), UC_ERR_OK);
    EXPECT_EQ(invoke(), syscalls::kStatusAccessViolation);
    ASSERT_EQ(events.size(), 3U);
    EXPECT_EQ(read_syscall(events.back())->fields.status, syscalls::kStatusAccessViolation);
    EXPECT_EQ(read_bytes(uc_, kWindow, 0x28), window_before);
}

// ---- registration: refusal statuses, overrides, undecodable stubs ---------

TEST_F(LoaderBuiltinsRegistrationTest, RefusalAndOverrideEmitTheFinalStatus)
{
    load_stub_ntdll({{"NtCreateEvent", 0x48}, {"NtDuplicateObject", 0x3C}});
    std::vector<std::vector<std::uint8_t>> events;
    state_.event_sink = [&events](EventTypeId type, const EventPreamble&,
                                  const std::span<const std::uint8_t> payload) {
        if (type == EventTypeId::kSyscall) {
            events.emplace_back(payload.begin(), payload.end());
        }
    };
    syscalls::SyscallFrame frame{};
    frame.number = 0x3C;
    frame.rcx = kProcessPseudo64;
    frame.rdx = 0x40; // an unknown source handle
    frame.r8 = kProcessPseudo64;
    frame.r9 = kWritePage + 0x600;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
              syscalls::kStatusInvalidHandle);
    ASSERT_EQ(events.size(), 1U);
    EXPECT_EQ(read_syscall(events.back())->fields.number, 0x3CU);
    EXPECT_EQ(read_syscall(events.back())->fields.status, syscalls::kStatusInvalidHandle);
    EXPECT_EQ(state_.syscall_names.at(0x3C), "NtDuplicateObject");

    // An explicit reject override applied after the deferred commit wins.
    state_.policy.set_entry(0x3C,
                            syscalls::PolicyEntry{.kind = syscalls::EntryKind::kReject,
                                                  .reject_status = syscalls::kStatusAccessDenied,
                                                  .builtin = syscalls::BuiltinHandler::kNone});
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, uc_, frame).status,
              syscalls::kStatusAccessDenied);
    ASSERT_EQ(events.size(), 2U);
    EXPECT_EQ(read_syscall(events.back())->fields.status, syscalls::kStatusAccessDenied);
}

TEST_F(LoaderBuiltinsRegistrationTest, UndecodableStubLeavesTheNumberUnbound)
{
    open_engine(UC_MODE_64);
    ASSERT_EQ(uc_mem_map(uc_, kStubNtdllBase, kStubNtdllSize, UC_PROT_ALL), UC_ERR_OK);
    const auto image = build_stub_ntdll({{"NtCreateEvent", 0x48}, {"NtDuplicateObject", 0x3C}});
    ASSERT_EQ(uc_mem_write(uc_, kStubNtdllBase, image.data(), image.size()), UC_ERR_OK);
    // Break the first export's canonical stub prefix: the enumerator skips it.
    const std::array<std::uint8_t, 8> garbage{0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    ASSERT_EQ(uc_mem_write(uc_, kStubNtdllBase + 0x3000, garbage.data(), garbage.size()),
              UC_ERR_OK);
    const auto resolved = syscalls::enumerate_ntdll_syscalls(uc_, kStubNtdllBase);
    ASSERT_EQ(resolved.size(), 1U);
    EXPECT_STREQ(resolved.front().name.data(), "NtDuplicateObject");
    engine::commit_deferred_name_builtins(state_.policy, resolved);
    EXPECT_TRUE(state_.policy.contains(0x3C));
    EXPECT_FALSE(state_.policy.contains(0x48));
    EXPECT_EQ(state_.policy.entry_for(0x48).kind, syscalls::EntryKind::kReject);
}

} // namespace
