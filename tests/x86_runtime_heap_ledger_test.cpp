// x86-runtime-heap-ledger: the width-correct NtAllocateVirtualMemory
// in/out slots, the deterministic x86 full-span first-fit allocator, the
// engine-owned SEH transition/scratch query record, and the
// NtDuplicateObject out-span answers the 0000b871 corpus depends on.
//
// Portable by design: every case drives the real seams against a hand-built
// unicorn guest - policy dispatch and dispatch_one_syscall (allocation and
// protect branches), apply_guest_allocation, the write-prot fault hook, the
// engine-owned ledger queries, mem_region_map registration/carving, the dump
// writer, and the alloc_space search. Nothing touches a captured snapshot or
// a host sample.

#include "alloc_space.h"
#include "dump_writer.h"
#include "engine_hooks.h"
#include "guest_objects.h"
#include "intercept.h"
#include "mem_region_map.h"
#include "rebuild_state.h"
#include "run.h"
#include "syscall_dispatch.h"
#include "syscall_policy.h"
#include "write_ledger.h"

#include <unicorn/unicorn.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace engine = sheller::engine;
namespace syscalls = sheller::syscalls;
namespace mem_region = sheller::engine::mem_region;

using mem_region::RegionRecord;

// --- guest fixture ---------------------------------------------------------

// The x86 SEH transition/scratch range the engine maps at run start.
constexpr std::uint64_t kSehBase = engine::kLayout86.alloc_base;
constexpr std::uint64_t kSehBytes = 0x21000;
// Two adjacent 4-byte out-slots exactly as the corpus holds them: the
// NtDuplicateObject targets 0x08007E64 / 0x08007E68 sit inside layer 0's
// callback stack (top 0x08007FF0).
constexpr std::uint64_t kProcSlot = 0x08007E64;
constexpr std::uint64_t kThreadSlot = 0x08007E68;
constexpr std::uint64_t kProcessCopyHandle = 0x5ECD0002;
constexpr std::uint64_t kThreadCopyHandle = 0x5ECD0003;
constexpr std::uint64_t kSentinel = 0xA5A5A5A5A5A5A5A5ull;
constexpr std::uint64_t kSlotPage = 0x06000000; // scratch page for the alloc slots

class X86HeapLedgerTest : public testing::Test {
  protected:
    void open_engine(const uc_mode mode)
    {
        ASSERT_EQ(uc_open(UC_ARCH_X86, mode, &raw_), UC_ERR_OK);
        unicorn_ = engine::UnicornEngine{raw_};
        state_.guest_mode = mode == UC_MODE_32 ? engine::GuestMode::kX86 : engine::GuestMode::kX64;
        state_.uc = raw_;
        if (state_.guest_mode == engine::GuestMode::kX86) {
            // The engine maps and registers the SEH range as run start does.
            ASSERT_EQ(uc_mem_map(raw_, kSehBase, kSehBytes, UC_PROT_ALL), UC_ERR_OK);
            state_.seh.trampoline = kSehBase;
            state_.seh.scratch = kSehBase + 0x1000;
        }
        // A writable scratch page carrying the in/out slots.
        ASSERT_EQ(uc_mem_map(raw_, kSlotPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
        build_ledger(/*with_engine_region=*/state_.guest_mode == engine::GuestMode::kX86);
        state_.write_ledger = ledger_.get();
    }

    void build_ledger(const bool with_engine_region)
    {
        regions_.clear();
        ledger_ = std::make_unique<engine::MemWriteLedger>(regions_);
        if (with_engine_region) {
            ledger_->add_engine_region(kSehBase, kSehBytes, engine::kPageExecuteReadwrite);
        }
    }

    void write_u64(const std::uint64_t at, const std::uint64_t value)
    {
        ASSERT_EQ(uc_mem_write(raw_, at, &value, sizeof value), UC_ERR_OK);
    }

    void write_u32(const std::uint64_t at, const std::uint32_t value)
    {
        ASSERT_EQ(uc_mem_write(raw_, at, &value, sizeof value), UC_ERR_OK);
    }

    std::uint32_t read_u32(const std::uint64_t at)
    {
        std::uint32_t value = 0;
        EXPECT_EQ(uc_mem_read(raw_, at, &value, sizeof value), UC_ERR_OK);
        return value;
    }

    syscalls::SyscallFrame allocate_frame()
    {
        state_.policy.set_builtin(kAllocNumber, syscalls::BuiltinHandler::kAllocateMemory);
        syscalls::SyscallFrame frame{};
        frame.number = kAllocNumber;
        frame.rdx = kSlotPage + 0x100; // *BaseAddress
        frame.r9 = kSlotPage + 0x108;  // *RegionSize
        return frame;
    }

    // Runs one NtAllocateVirtualMemory through parse + apply.
    syscalls::SyscallOutcome run_allocate(syscalls::SyscallFrame& frame, const bool sample_issued)
    {
        auto outcome = syscalls::dispatch_syscall(state_.policy, raw_, frame, {});
        if (outcome.map_size != 0) {
            engine::apply_guest_allocation(raw_, frame, outcome, state_, sample_issued);
        }
        return outcome;
    }

    static constexpr std::uint32_t kAllocNumber = 0x18;

    uc_engine* raw_{};
    engine::UnicornEngine unicorn_{nullptr};
    engine::SyscallRunState state_{};
    std::vector<RegionRecord> regions_;
    std::unique_ptr<engine::MemWriteLedger> ledger_;
};

// --- 4.1 width --------------------------------------------------------------

TEST_F(X86HeapLedgerTest, X86ZeroPreferenceAllocatesFromCursorAndKeepsSentinels)
{
    open_engine(UC_MODE_32);
    // base slot and its neighbour carry sentinels; only the 4-byte slots may
    // change.
    write_u32(kSlotPage + 0x100, 0);
    write_u32(kSlotPage + 0x104, 0xDEADBEEF);
    write_u32(kSlotPage + 0x108, 0x3000);
    write_u32(kSlotPage + 0x10C, 0xFEEDFACE);
    auto frame = allocate_frame();
    const auto outcome = run_allocate(frame, /*sample_issued=*/false);

    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_EQ(read_u32(kSlotPage + 0x100), 0x08021000u); // the shared cursor
    EXPECT_EQ(read_u32(kSlotPage + 0x104), 0xDEADBEEFu); // neighbour untouched
    EXPECT_EQ(read_u32(kSlotPage + 0x108), 0x3000u);
    EXPECT_EQ(read_u32(kSlotPage + 0x10C), 0xFEEDFACEu);
}

TEST_F(X86HeapLedgerTest, X86NonZeroPreferenceIsHonoredWhenFree)
{
    open_engine(UC_MODE_32);
    constexpr std::uint32_t kPref = 0x20000000;
    write_u32(kSlotPage + 0x100, kPref);
    write_u32(kSlotPage + 0x104, 0x11111111);
    write_u32(kSlotPage + 0x108, 0x1000);
    write_u32(kSlotPage + 0x10C, 0x22222222);
    auto frame = allocate_frame();
    const auto outcome = run_allocate(frame, false);

    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_EQ(read_u32(kSlotPage + 0x100), kPref);
    EXPECT_EQ(read_u32(kSlotPage + 0x104), 0x11111111u);
    EXPECT_EQ(read_u32(kSlotPage + 0x108), 0x1000u);
    EXPECT_EQ(read_u32(kSlotPage + 0x10C), 0x22222222u);
}

TEST_F(X86HeapLedgerTest, X86UnrepresentableSizeIsRejectedBeforeMapping)
{
    open_engine(UC_MODE_32);
    write_u32(kSlotPage + 0x100, 0);
    write_u32(kSlotPage + 0x108, 0xFFFFFFFFu); // rounds to 4GB
    auto frame = allocate_frame();
    const auto outcome = run_allocate(frame, false);

    EXPECT_EQ(outcome.status, syscalls::kStatusInvalidParameter);
    EXPECT_EQ(outcome.map_size, 0u);
    // Both slots keep their originals (the policy refuses before any write).
    EXPECT_EQ(read_u32(kSlotPage + 0x100), 0u);
    EXPECT_EQ(read_u32(kSlotPage + 0x108), 0xFFFFFFFFu);
    // No mapping appeared at the cursor.
    uc_mem_region* regions = nullptr;
    std::uint32_t count = 0;
    ASSERT_EQ(uc_mem_regions(raw_, &regions, &count), UC_ERR_OK);
    for (std::uint32_t i = 0; i < count; ++i) {
        EXPECT_FALSE(regions[i].begin == 0x08021000u);
    }
    uc_free(regions);
}

TEST_F(X86HeapLedgerTest, X86UnreadableSlotsAreRefusedAtParseWithNoMappingOrRecord)
{
    open_engine(UC_MODE_32);
    write_u32(kSlotPage + 0x100, 0x5A5A5A5Au);
    auto frame = allocate_frame();
    // The size slot is unmapped: the four-byte parse read fails, which is the
    // ACCESS_VIOLATION answer - and nothing is mapped or recorded.
    frame.r9 = 0x0C000000;
    const auto outcome = run_allocate(frame, false);

    EXPECT_EQ(outcome.status, syscalls::kStatusAccessViolation);
    EXPECT_EQ(outcome.map_size, 0u);
    EXPECT_EQ(read_u32(kSlotPage + 0x100), 0x5A5A5A5Au); // base slot untouched
    std::uint32_t probe = 0;
    EXPECT_NE(uc_mem_read(raw_, 0x08021000, &probe, sizeof probe), UC_ERR_OK);
    EXPECT_EQ(state_.write_ledger->writable_protection_at(0x08021000), 0u);
}

TEST_F(X86HeapLedgerTest, X86ApplyRollsBackMappingAndWrittenSlotOnWriteFailure)
{
    open_engine(UC_MODE_32);
    // Drive the apply seam directly: the out-span probe says the size slot is
    // outside every mapping, so the answer must undo the mapping and the base
    // slot it already wrote, and commit no record.
    write_u32(kSlotPage + 0x100, 0x5A5A5A5Au);
    syscalls::SyscallFrame frame{};
    frame.rsp = kSlotPage + 0x800;
    frame.rdx = kSlotPage + 0x100;
    frame.r9 = 0x0C000000; // unmapped
    syscalls::SyscallOutcome outcome{};
    outcome.map_base = 0;
    outcome.map_size = 0x3000;
    engine::apply_guest_allocation(raw_, frame, outcome, state_, /*sample_issued=*/false);

    EXPECT_EQ(outcome.status, syscalls::kStatusAccessViolation);
    EXPECT_EQ(read_u32(kSlotPage + 0x100), 0x5A5A5A5Au);
    std::uint32_t probe = 0;
    EXPECT_NE(uc_mem_read(raw_, 0x08021000, &probe, sizeof probe), UC_ERR_OK);
    EXPECT_EQ(state_.write_ledger->writable_protection_at(0x08021000), 0u);
}

TEST_F(X86HeapLedgerTest, X64KeepsEightByteSlotsAndHandlesAboveFourGigabytes)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kHighBase = 0x7F0000000000ull; // the x64 default
    // Non-overlapping 8-byte slots with 8-byte sentinel gaps around each.
    constexpr std::uint64_t kBaseSlot = kSlotPage + 0x100;
    constexpr std::uint64_t kBaseSentinel = kSlotPage + 0x110;
    constexpr std::uint64_t kSizeSlot = kSlotPage + 0x120;
    constexpr std::uint64_t kSizeSentinel = kSlotPage + 0x130;
    write_u64(kBaseSlot, 0);
    write_u64(kBaseSentinel, kSentinel);
    write_u64(kSizeSlot, 0x1000);
    write_u64(kSizeSentinel, kSentinel);
    auto frame = allocate_frame();
    frame.rdx = kBaseSlot;
    frame.r9 = kSizeSlot;
    const auto outcome = run_allocate(frame, false);

    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    std::uint64_t base_out = 0;
    ASSERT_EQ(uc_mem_read(raw_, kBaseSlot, &base_out, sizeof base_out), UC_ERR_OK);
    EXPECT_EQ(base_out, kHighBase);
    std::uint64_t size_out = 0;
    ASSERT_EQ(uc_mem_read(raw_, kSizeSlot, &size_out, sizeof size_out), UC_ERR_OK);
    EXPECT_EQ(size_out, 0x1000u);
    std::uint64_t neighbour = 0;
    ASSERT_EQ(uc_mem_read(raw_, kBaseSentinel, &neighbour, sizeof neighbour), UC_ERR_OK);
    EXPECT_EQ(neighbour, kSentinel);
    ASSERT_EQ(uc_mem_read(raw_, kSizeSentinel, &neighbour, sizeof neighbour), UC_ERR_OK);
    EXPECT_EQ(neighbour, kSentinel);
}

// --- 4.2 address space ------------------------------------------------------

// x64 explicit base placement (the -f container's RTL push-lock walk):
// a MEM_COMMIT inside a MEM_RESERVE span is answered in place at the
// reservation's base, an explicit base that collides with memory the caller
// does not own is refused (never relocated), a reserve over live memory is
// refused, a commit with a different protection actually flips it, and the
// automatic sweep returns 64 KiB allocation-granularity-aligned bases. The
// pre-fix walk relocated an explicit request upward by its size, answering a
// base the guest never asked for - and, because the step is not the
// granularity, not even 64 KiB aligned (the -f container's RTL decoded
// 0x7f0000104000 into 0x7f0000100000, an unmapped 16 KiB hole between two
// commits, and faulted).
namespace {
constexpr std::uint32_t kMemCommit = 0x1000;
constexpr std::uint32_t kMemReserve = 0x2000;
} // namespace

// Drives one x64 NtAllocateVirtualMemory through the real ABI: the in/out
// base and size slots, AllocationType at stack arg 0 and Protect at stack
// arg 1 (exactly how dispatch_syscall reads them).
TEST_F(X86HeapLedgerTest, X64CommitInsideReservationAnswersInPlace)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlotBase = kSlotPage + 0x100;
    constexpr std::uint64_t kSlotSize = kSlotPage + 0x120;
    std::array<std::uint64_t, syscalls::kFrameStackArgCount> stack_args{};

    // MEM_RESERVE 1 MiB with a base preference of the deterministic start.
    write_u64(kSlotBase, 0x7F0000000000ull);
    write_u64(kSlotSize, 0x100000);
    stack_args[0] = kMemReserve;
    stack_args[1] = 0x01; // PAGE_NOACCESS
    auto reserve_frame = allocate_frame();
    reserve_frame.rdx = kSlotBase;
    reserve_frame.r9 = kSlotSize;
    reserve_frame.stack_args = &stack_args;
    const auto reserve = run_allocate(reserve_frame, false);
    ASSERT_EQ(reserve.status, syscalls::kStatusSuccess);
    std::uint64_t reserved_base = 0;
    ASSERT_EQ(uc_mem_read(raw_, kSlotBase, &reserved_base, sizeof reserved_base), UC_ERR_OK);
    EXPECT_EQ(reserved_base, 0x7F0000000000ull);

    // MEM_COMMIT a sub-span naming the reservation base, with PAGE_READWRITE.
    write_u64(kSlotBase, reserved_base);
    write_u64(kSlotSize, 0x14000);
    stack_args[0] = kMemCommit;
    stack_args[1] = 0x04; // PAGE_READWRITE
    auto commit_frame = allocate_frame();
    commit_frame.rdx = kSlotBase;
    commit_frame.r9 = kSlotSize;
    commit_frame.stack_args = &stack_args;
    const auto commit = run_allocate(commit_frame, false);

    EXPECT_EQ(commit.status, syscalls::kStatusSuccess);
    std::uint64_t base_out = 0;
    ASSERT_EQ(uc_mem_read(raw_, kSlotBase, &base_out, sizeof base_out), UC_ERR_OK);
    // Answered at the requested base - never relocated.
    EXPECT_EQ(base_out, reserved_base);
    std::uint64_t size_out = 0;
    ASSERT_EQ(uc_mem_read(raw_, kSlotSize, &size_out, sizeof size_out), UC_ERR_OK);
    EXPECT_EQ(size_out, 0x14000u);
    // The committed protection is really applied to unicorn: a read of the
    // first committed byte succeeds (the reserve had it PAGE_NOACCESS).
    std::uint8_t probe = 0;
    EXPECT_EQ(uc_mem_read(raw_, reserved_base, &probe, sizeof probe), UC_ERR_OK);
    // The ledger lets the guest store there (the commit flipped it writable,
    // the same deferred-grant shape NtProtectVirtualMemory leaves); the
    // authoritative protection answer is the region map's apply_protection.
    EXPECT_TRUE(state_.write_ledger->tracks_writable(reserved_base));
}

TEST_F(X86HeapLedgerTest, X64ExplicitBaseCollisionIsRefusedNotRelocated)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kOccupied = 0x7F0000000000ull;
    // Memory the caller does not own at the requested base.
    ASSERT_EQ(uc_mem_map(raw_, kOccupied, 0x1000, UC_PROT_READ | UC_PROT_WRITE), UC_ERR_OK);

    constexpr std::uint64_t kSlotBase = kSlotPage + 0x100;
    constexpr std::uint64_t kSlotSize = kSlotPage + 0x120;
    std::array<std::uint64_t, syscalls::kFrameStackArgCount> stack_args{};
    write_u64(kSlotBase, kOccupied);
    write_u64(kSlotSize, 0x14000);
    stack_args[0] = kMemCommit | kMemReserve; // a reserve over live memory
    stack_args[1] = 0x04;
    auto frame = allocate_frame();
    frame.rdx = kSlotBase;
    frame.r9 = kSlotSize;
    frame.stack_args = &stack_args;
    const auto outcome = run_allocate(frame, false);

    // STATUS_CONFLICTING_ADDRESSES, and the base slot is not rewritten with a
    // relocated answer.
    EXPECT_EQ(outcome.status, engine::kStatusConflictingAddresses);
    std::uint64_t base_out = 0;
    ASSERT_EQ(uc_mem_read(raw_, kSlotBase, &base_out, sizeof base_out), UC_ERR_OK);
    EXPECT_EQ(base_out, kOccupied);
}

TEST_F(X86HeapLedgerTest, X64AutomaticPlacementReturnsGranularityAlignedBases)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlotBase = kSlotPage + 0x100;
    constexpr std::uint64_t kSlotSize = kSlotPage + 0x120;
    std::array<std::uint64_t, syscalls::kFrameStackArgCount> stack_args{};
    stack_args[0] = kMemCommit;
    stack_args[1] = 0x04;
    // A non-granularity size: the pre-fix walk stepped by this size and drifted
    // off 64 KiB after the first collision.
    std::uint64_t expected = 0x7F0000000000ull;
    for (int i = 0; i < 5; ++i) {
        write_u64(kSlotBase, 0);
        write_u64(kSlotSize, 0x14000);
        auto frame = allocate_frame();
        frame.rdx = kSlotBase;
        frame.r9 = kSlotSize;
        frame.stack_args = &stack_args;
        const auto outcome = run_allocate(frame, false);
        ASSERT_EQ(outcome.status, syscalls::kStatusSuccess);
        std::uint64_t base_out = 0;
        ASSERT_EQ(uc_mem_read(raw_, kSlotBase, &base_out, sizeof base_out), UC_ERR_OK);
        EXPECT_EQ(base_out, expected);
        EXPECT_EQ(base_out & 0xFFFF, 0u) << "automatic base must be 64 KiB aligned";
        // The next automatic allocation must land on the next granularity
        // boundary above this one.
        expected = (base_out + 0x14000 + 0xFFFF) & ~std::uint64_t{0xFFFF};
    }
}

// A granularity-multiple request (0x10000) must advance to the next boundary
// after a collision instead of stopping: the pre-fix `base <= next` guard
// treated the round-up's equality as overflow and returned NO_MEMORY on the
// very first collision.
TEST_F(X86HeapLedgerTest, X64GranularityMultipleRequestAdvancesAfterCollision)
{
    open_engine(UC_MODE_64);
    constexpr std::uint64_t kSlotBase = kSlotPage + 0x100;
    constexpr std::uint64_t kSlotSize = kSlotPage + 0x120;
    std::array<std::uint64_t, syscalls::kFrameStackArgCount> stack_args{};
    stack_args[0] = kMemCommit;
    stack_args[1] = 0x04;
    // Two 64 KiB requests: the second must land at +0x10000, not fail.
    write_u64(kSlotBase, 0);
    write_u64(kSlotSize, 0x10000);
    auto first_frame = allocate_frame();
    first_frame.rdx = kSlotBase;
    first_frame.r9 = kSlotSize;
    first_frame.stack_args = &stack_args;
    const auto first = run_allocate(first_frame, false);
    ASSERT_EQ(first.status, syscalls::kStatusSuccess);
    std::uint64_t first_base = 0;
    ASSERT_EQ(uc_mem_read(raw_, kSlotBase, &first_base, sizeof first_base), UC_ERR_OK);

    write_u64(kSlotBase, 0);
    write_u64(kSlotSize, 0x10000);
    auto second_frame = allocate_frame();
    second_frame.rdx = kSlotBase;
    second_frame.r9 = kSlotSize;
    second_frame.stack_args = &stack_args;
    const auto second = run_allocate(second_frame, false);
    ASSERT_EQ(second.status, syscalls::kStatusSuccess);
    std::uint64_t second_base = 0;
    ASSERT_EQ(uc_mem_read(raw_, kSlotBase, &second_base, sizeof second_base), UC_ERR_OK);
    EXPECT_EQ(second_base, first_base + 0x10000);
}

// A helper that maps an occupancy wall inside the x86 allocation band.
class X86AllocSpaceTest : public X86HeapLedgerTest {
  protected:
    void map_wall(const std::uint64_t base, const std::uint64_t size)
    {
        ASSERT_EQ(uc_mem_map(raw_, base, static_cast<std::size_t>(size), UC_PROT_ALL), UC_ERR_OK);
        walls_.push_back({base, size});
    }
    std::vector<std::pair<std::uint64_t, std::uint64_t>> walls_;
};

TEST_F(X86AllocSpaceTest, FirstCandidateSpanPartiallyOccupiedSkipsToNextFreeGap)
{
    open_engine(UC_MODE_32);
    // A captured region occupies the pages after the cursor head, so a
    // multi-page request cannot start at the cursor.
    map_wall(0x08022000, 0x2000);
    const auto span = engine::find_free_alloc_span(raw_, 0x08021000, 0x5000, 0x30000000);
    ASSERT_TRUE(span.has_value());
    EXPECT_EQ(*span, 0x08024000u);
}

TEST_F(X86AllocSpaceTest, ExplicitPreferenceStraddlingAReservedPageUsesTheGapAbove)
{
    open_engine(UC_MODE_32);
    const auto reserved = engine::standard_reserved_spans(std::nullopt);
    // The preference's tail would cover KUSER; the answer is the next gap.
    const auto span =
        engine::find_free_alloc_span(raw_, 0x7FFDF000, 0x2000, 0x100000000ull, reserved);
    ASSERT_TRUE(span.has_value());
    EXPECT_EQ(*span, 0x7FFE1000u);
}

TEST_F(X86AllocSpaceTest, NewAllocationsAreNotPulledIntoTheSehRange)
{
    open_engine(UC_MODE_32);
    const auto reserved = engine::standard_reserved_spans(std::nullopt);
    // Start the search at the head of the engine range: the mapped SEH block
    // must push the first span to exactly its tail, never into it.
    const auto inside = engine::find_free_alloc_span(raw_, kSehBase, 0x1000, 0x30000000, reserved);
    ASSERT_TRUE(inside.has_value());
    EXPECT_EQ(*inside, kSehBase + kSehBytes);
    // And from the cursor the first span is the cursor itself.
    const auto at_cursor =
        engine::find_free_alloc_span(raw_, 0x08021000, 0x1000, 0x30000000, reserved);
    ASSERT_TRUE(at_cursor.has_value());
    EXPECT_EQ(*at_cursor, 0x08021000u);
}

TEST_F(X86AllocSpaceTest, OutSpanAcrossAdjacentMappingsCountsAsMapped)
{
    open_engine(UC_MODE_32);
    // Two adjacent one-page mappings: the slot at the very end of the first
    // page is fully writable across the seam, exactly as a real contiguous
    // commit would be.
    constexpr std::uint64_t kSeamPage = 0x0E000000;
    ASSERT_EQ(uc_mem_map(raw_, kSeamPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    ASSERT_EQ(uc_mem_map(raw_, kSeamPage + 0x1000, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    EXPECT_TRUE(engine::guest_span_mapped(raw_, kSeamPage + 0x1000 - 2, 4));
    EXPECT_TRUE(engine::guest_span_mapped(raw_, kSeamPage + 0x1000 - 4, 4));
    // A hole between two mappings refuses the span.
    constexpr std::uint64_t kHolePage = 0x0E100000;
    ASSERT_EQ(uc_mem_map(raw_, kHolePage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    ASSERT_EQ(uc_mem_map(raw_, kHolePage + 0x2000, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    EXPECT_FALSE(engine::guest_span_mapped(raw_, kHolePage + 0x1000 - 2, 4));
}

TEST_F(X86AllocSpaceTest, RepeatedRequestsAndExhaustionAreDeterministic)
{
    open_engine(UC_MODE_32);
    const auto reserved = engine::standard_reserved_spans(std::nullopt);
    // Three satisfiable allocations then one that cannot fit.
    std::vector<std::optional<std::uint64_t>> first;
    std::vector<std::optional<std::uint64_t>> second;
    for (auto* run : {&first, &second}) {
        engine::UnicornEngine fresh{nullptr};
        uc_engine* guest = nullptr;
        ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_32, &guest), UC_ERR_OK);
        fresh = engine::UnicornEngine{guest};
        ASSERT_EQ(uc_mem_map(guest, kSehBase, kSehBytes, UC_PROT_ALL), UC_ERR_OK);
        std::uint64_t cursor = 0x08021000;
        for (int i = 0; i < 3; ++i) {
            const auto span =
                engine::find_free_alloc_span(guest, cursor, 0x1000, 0x30000000, reserved);
            run->push_back(span);
            if (span.has_value()) {
                ASSERT_EQ(uc_mem_map(guest, *span, 0x1000, UC_PROT_ALL), UC_ERR_OK);
                cursor = *span + 0x1000;
            }
        }
        // A request larger than the whole band fails.
        run->push_back(
            engine::find_free_alloc_span(guest, cursor, 0x28000000, 0x30000000, reserved));
    }
    ASSERT_EQ(first.size(), second.size());
    EXPECT_EQ(first, second);
    ASSERT_TRUE(first[0].has_value());
    EXPECT_EQ(*first[0], 0x08021000u);
    ASSERT_TRUE(first[1].has_value());
    EXPECT_EQ(*first[1], 0x08022000u);
    ASSERT_TRUE(first[2].has_value());
    EXPECT_EQ(*first[2], 0x08023000u);
    EXPECT_FALSE(first[3].has_value());
}

TEST_F(X86AllocSpaceTest, SearchStaysUnderTheFourGigabyteCeiling)
{
    open_engine(UC_MODE_32);
    const auto reserved = engine::standard_reserved_spans(std::nullopt);
    // A span that would cross 4GB must not be answered.
    const auto span =
        engine::find_free_alloc_span(raw_, 0xFFFFFF00ull, 0x1000, 0x100000000ull, reserved);
    EXPECT_FALSE(span.has_value());
}

// --- 4.3 NtDuplicateObject spans + engine writable query ---------------------

TEST_F(X86HeapLedgerTest, DuplicateObjectWritesBothAndSeesEngineRangeWritable)
{
    open_engine(UC_MODE_32);
    // Layer-0 callback stack slots: adjacent 4-byte out-slots, sentinel above
    // and below.
    write_u32(kProcSlot - 4, 0x11111111u);
    write_u32(kProcSlot, 0x22222222u);
    write_u32(kThreadSlot, 0x33333333u);
    write_u32(kThreadSlot + 4, 0x44444444u);
    // Both four-byte spans are writable through the engine query record.
    for (std::size_t i = 0; i < 4; ++i) {
        EXPECT_EQ(ledger_->writable_protection_at(kProcSlot + i), engine::kPageExecuteReadwrite);
        EXPECT_EQ(ledger_->writable_protection_at(kThreadSlot + i), engine::kPageExecuteReadwrite);
    }
    // ... while the first-write fault path's tracked-only query keeps them out
    // (no first-touch grant).
    EXPECT_EQ(ledger_->tracked_protection_at(kProcSlot), 0u);

    state_.policy.set_builtin(0x3C, syscalls::BuiltinHandler::kDuplicateObject);
    syscalls::SyscallFrame frame{};
    frame.number = 0x3C;
    frame.rcx = 0xFFFFFFFFu; // SourceProcess -1
    frame.r8 = 0xFFFFFFFFu;  // TargetProcess -1
    // Process copy.
    frame.rdx = 0xFFFFFFFFu;
    frame.r9 = kProcSlot;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, raw_, frame).status, syscalls::kStatusSuccess);
    EXPECT_EQ(read_u32(kProcSlot), static_cast<std::uint32_t>(kProcessCopyHandle));
    EXPECT_EQ(read_u32(kProcSlot - 4), 0x11111111u);
    // Thread copy.
    frame.rdx = 0xFFFFFFFEu;
    frame.r9 = kThreadSlot;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, raw_, frame).status, syscalls::kStatusSuccess);
    EXPECT_EQ(read_u32(kThreadSlot), static_cast<std::uint32_t>(kThreadCopyHandle));
    EXPECT_EQ(read_u32(kThreadSlot + 4), 0x44444444u);
    // Neither copy clobbered the other: the process slot still holds its own
    // handle, and the thread slot holds its own.
    EXPECT_EQ(read_u32(kProcSlot), static_cast<std::uint32_t>(kProcessCopyHandle));
}

TEST_F(X86HeapLedgerTest, DuplicateObjectRefusesReadOnlyUnmappedAndReservedSpans)
{
    open_engine(UC_MODE_32);
    state_.policy.set_builtin(0x3C, syscalls::BuiltinHandler::kDuplicateObject);
    syscalls::SyscallFrame frame{};
    frame.number = 0x3C;
    frame.rcx = 0xFFFFFFFFu;
    frame.rdx = 0xFFFFFFFFu;
    frame.r8 = 0xFFFFFFFFu;

    // A read-only tracked page (its out-span query answers zero).
    constexpr std::uint64_t kReadOnly = 0x06100000;
    ASSERT_EQ(uc_mem_map(raw_, kReadOnly, 0x1000, UC_PROT_READ), UC_ERR_OK);
    auto ledger_with_ro = engine::MemWriteLedger{std::array<RegionRecord, 1>{
        RegionRecord{kReadOnly, 0x1000, engine::kPageReadonly, engine::kMemPrivate}}};
    auto* const saved = state_.write_ledger;
    state_.write_ledger = &ledger_with_ro;
    frame.r9 = kReadOnly + 0x10;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, raw_, frame).status,
              syscalls::kStatusAccessViolation);

    // An unmapped address.
    frame.r9 = 0x0D000000;
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, raw_, frame).status,
              syscalls::kStatusAccessViolation);

    // The WOW64 transition page, refused on any intersection - asked with the
    // page reserved (as the capture route seeds it).
    state_.write_ledger = saved;
    state_.wow64_stub_page = engine::Wow64StubPage{engine::kLoaderWow64StubBase, true};
    const auto seh_end = kSehBase + kSehBytes;
    frame.r9 = seh_end - 2; // a span that reaches past the engine range into unmapped space
    EXPECT_EQ(engine::dispatch_one_syscall(&state_, raw_, frame).status,
              syscalls::kStatusAccessViolation);
}

// --- a refused allocation leaves no behavior fiction ------------------------

TEST_F(X86HeapLedgerTest, RefusedAllocationEmitsNoProtectFactAndInstallsNoWindow)
{
    open_engine(UC_MODE_32);
    // The whole auto band cannot hold the request: apply refuses with
    // STATUS_NO_MEMORY. The behavior surface must stay untouched - no
    // kProtect fact at address 0, and no code window over [0, size).
    write_u32(kSlotPage + 0x100, 0);
    write_u32(kSlotPage + 0x108, 0x28000000); // page-aligned, larger than the band
    auto frame = allocate_frame();
    frame.rsp = kSlotPage + 0x800;
    write_u32(frame.rsp + 0x30, 0x40); // Protect = PAGE_EXECUTE_READWRITE

    std::vector<engine::BehaviorFact> facts;
    state_.behavior_sink = [&facts](const engine::BehaviorFact& fact) { facts.push_back(fact); };

    const auto outcome = engine::dispatch_one_syscall(&state_, raw_, frame);
    EXPECT_EQ(outcome.status, syscalls::kStatusNoMemory);
    for (const auto& fact : facts) {
        EXPECT_NE(fact.kind, engine::BehaviorFact::Kind::kProtect)
            << "a refused allocation must not report a protect fact";
        EXPECT_NE(fact.addr, 0u);
    }

    // Executing inside the would-be window must stay silent: a phantom
    // [0, size) hook would emit a kCode fact here. The probe page sits at the
    // lowest user base, inside the refused request's span.
    constexpr std::uint64_t kWitnessPage = 0x10000;
    ASSERT_EQ(uc_mem_map(raw_, kWitnessPage, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    const std::array<std::uint8_t, 2> nops{0x90, 0x90};
    ASSERT_EQ(uc_mem_write(raw_, kWitnessPage, nops.data(), nops.size()), UC_ERR_OK);
    const auto facts_before = facts.size();
    ASSERT_EQ(uc_emu_start(raw_, kWitnessPage, kWitnessPage + nops.size(), 0, 1), UC_ERR_OK);
    for (std::size_t i = facts_before; i < facts.size(); ++i) {
        EXPECT_NE(facts[i].kind, engine::BehaviorFact::Kind::kCode)
            << "a refused allocation must not install a code window";
    }
}

TEST_F(X86HeapLedgerTest, SlotAtTheFinalMappedBytesSucceeds)
{
    open_engine(UC_MODE_32);
    // The page's last four bytes are fully mapped: the slot must succeed, not
    // be mistaken for a crossing span.
    constexpr std::uint64_t kTail = kSlotPage + 0x1000 - 4;
    write_u32(kTail, 0);
    write_u32(kSlotPage + 0x200, 0x2000); // size slot elsewhere on the page
    auto frame = allocate_frame();
    frame.rdx = kTail;
    frame.r9 = kSlotPage + 0x200;
    const auto outcome = run_allocate(frame, false);
    EXPECT_EQ(outcome.status, syscalls::kStatusSuccess);
    EXPECT_EQ(read_u32(kTail), 0x08021000u);
    EXPECT_EQ(read_u32(kSlotPage + 0x200), 0x2000u);
}

TEST_F(X86HeapLedgerTest, ExplicitSectionViewCrossingIntoTtheSehRangeIsRefused)
{
    open_engine(UC_MODE_32);
    // A caller-reserved base whose span reaches the engine block: the commit
    // is refused and the engine page keeps its bytes.
    engine::SectionObject section;
    section.view_size = 0x2000;
    state_.sections.push_back(section);
    const auto handle = engine::kSectionHandleBase;
    constexpr std::uint64_t kEnginePage = kSehBase + 0x1000;
    const std::array<std::uint8_t, 4> engine_canary{0xDE, 0xAD, 0xBE, 0xEF};
    ASSERT_EQ(uc_mem_write(raw_, kEnginePage, engine_canary.data(), engine_canary.size()),
              UC_ERR_OK);

    const auto drive = [this, handle](const std::uint64_t requested, std::uint64_t& answered) {
        syscalls::SyscallFrame frame{};
        syscalls::SyscallOutcome outcome;
        outcome.map_view_handle = handle;
        outcome.map_view_base_ptr = kSlotPage + 0x300;
        outcome.map_view_size_ptr = 0;
        write_u32(kSlotPage + 0x300, static_cast<std::uint32_t>(requested));
        engine::apply_map_view_of_section(state_, raw_, frame, outcome);
        answered = 0;
        if (outcome.status == syscalls::kStatusSuccess) {
            answered = read_u32(kSlotPage + 0x300);
        }
        return outcome.status;
    };
    std::uint64_t answered = 0;
    // Starts one page below the engine block: the 0x2000 span crosses into it.
    EXPECT_EQ(drive(kSehBase - 0x1000, answered), syscalls::kStatusInvalidParameter);
    EXPECT_EQ(answered, 0u);
    std::array<std::uint8_t, 4> after{};
    ASSERT_EQ(uc_mem_read(raw_, kEnginePage, after.data(), after.size()), UC_ERR_OK);
    EXPECT_EQ(after, engine_canary);
    // A span wholly below the block still commits (the guard is narrow).
    EXPECT_EQ(drive(kSehBase - 0x2000, answered), syscalls::kStatusSuccess);
    EXPECT_EQ(answered, kSehBase - 0x2000);
}

TEST_F(X86HeapLedgerTest, SuccessfulAllocationWindowCoversExactlyItsSpan)
{
    open_engine(UC_MODE_32);
    // Positive control for the success gate AND for the inclusive hook end:
    // the first and last byte of the span fire kCode, the first byte after it
    // does not. Unicorn's hook range end is inclusive, which is why the call
    // passes base + size - 1.
    write_u32(kSlotPage + 0x100, 0);
    write_u32(kSlotPage + 0x108, 0x1000);
    auto frame = allocate_frame();
    frame.rsp = kSlotPage + 0x800;
    write_u32(frame.rsp + 0x30, 0x40);

    std::vector<engine::BehaviorFact> facts;
    state_.behavior_sink = [&facts](const engine::BehaviorFact& fact) { facts.push_back(fact); };
    const auto outcome = engine::dispatch_one_syscall(&state_, raw_, frame);
    ASSERT_EQ(outcome.status, syscalls::kStatusSuccess);
    constexpr std::uint64_t kWindow = 0x08021000;
    bool protect_seen = false;
    for (const auto& fact : facts) {
        if (fact.kind == engine::BehaviorFact::Kind::kProtect) {
            protect_seen = true;
            EXPECT_EQ(fact.addr, kWindow);
        }
    }
    EXPECT_TRUE(protect_seen);

    const std::array<std::uint8_t, 2> nops{0x90, 0x90};
    ASSERT_EQ(uc_mem_write(raw_, kWindow, nops.data(), nops.size()), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(raw_, kWindow + 0xFFF, nops.data(), 1), UC_ERR_OK);
    constexpr std::uint64_t kNext = kWindow + 0x1000;
    ASSERT_EQ(uc_mem_map(raw_, kNext, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(raw_, kNext, nops.data(), nops.size()), UC_ERR_OK);

    const auto exec_one = [this](const std::uint64_t at) {
        return uc_emu_start(raw_, at, at + 1, 0, 1);
    };
    const auto count_code_facts = [&facts, &exec_one](const std::uint64_t at) {
        const auto before = facts.size();
        static_cast<void>(exec_one(at));
        std::size_t codes = 0;
        for (std::size_t i = before; i < facts.size(); ++i) {
            if (facts[i].kind == engine::BehaviorFact::Kind::kCode) {
                ++codes;
            }
        }
        return codes;
    };
    EXPECT_EQ(count_code_facts(kWindow), 1u);
    EXPECT_EQ(count_code_facts(kWindow + 0xFFF), 1u) << "the span's last byte is inside the window";
    EXPECT_EQ(count_code_facts(kNext), 0u) << "the window must stop one byte before the next page";
}

// --- the write-grant loop keeps off engine pages -----------------------------

TEST_F(X86HeapLedgerTest, DeferredWriteGrantSkipsEngineOwnedPages)
{
    open_engine(UC_MODE_32);
    // A tracked page sits directly below the engine block; a cross-page store
    // starting on it names both pages. Only the tracked page may receive a
    // deferred write grant - the engine page is not the guest's to write.
    constexpr std::uint64_t kTracked = kSehBase - 0x1000;
    ledger_->add_region(kTracked, 0x1000, engine::kPageReadwrite, engine::kMemPrivate);
    ASSERT_TRUE(ledger_->engine_owned(kSehBase));
    ASSERT_FALSE(ledger_->engine_owned(kTracked));

    state_.pending_write_grants.clear();
    const std::uint64_t straddling = kSehBase - 4; // 8 bytes: 4 below, 4 inside
    static_cast<void>(
        engine::on_mem_write_prot_callback(raw_, UC_MEM_WRITE, straddling, 8, 0, &state_));

    std::vector<std::uint64_t> granted;
    for (const auto& [page, perms] : state_.pending_write_grants) {
        static_cast<void>(perms);
        granted.push_back(page);
    }
    EXPECT_EQ(granted.size(), 1u);
    EXPECT_EQ(granted.front(), kTracked);
    // And the engine page itself never takes a grant even when the store
    // starts inside it.
    state_.pending_write_grants.clear();
    static_cast<void>(
        engine::on_mem_write_prot_callback(raw_, UC_MEM_WRITE, kSehBase + 4, 8, 0, &state_));
    EXPECT_TRUE(state_.pending_write_grants.empty());
}

// --- protection flip keeps the engine query in step -------------------------

TEST_F(X86HeapLedgerTest, ProtectionFlipUpdatesEngineQueryAndKeepsIdentity)
{
    open_engine(UC_MODE_32);
    constexpr std::uint64_t kScratchPage = engine::kLayout86.alloc_base + 0x1000;
    EXPECT_EQ(ledger_->writable_protection_at(kScratchPage + 0x10), engine::kPageExecuteReadwrite);
    ledger_->set_engine_protection(kScratchPage, 0x1000, engine::kPageReadonly);
    EXPECT_EQ(ledger_->writable_protection_at(kScratchPage + 0x10), 0u);
    // An adjacent page of the same registered range keeps its protection.
    EXPECT_EQ(ledger_->writable_protection_at(engine::kLayout86.alloc_base + 0x2000 + 0x10),
              engine::kPageExecuteReadwrite);
    // Outside the engine range and no tracked region: zero.
    EXPECT_EQ(ledger_->writable_protection_at(0x04000000), 0u);
}

TEST_F(X86HeapLedgerTest, SyscallProtectKeepsEngineQueryAndUnicornPermissionsHonest)
{
    open_engine(UC_MODE_32);
    state_.seh_region_registered = true;
    state_.policy.set_builtin(0x50, syscalls::BuiltinHandler::kProtectVirtualMemory);

    constexpr std::uint64_t kTarget = engine::kLayout86.alloc_base + 0x1000;
    constexpr std::uint64_t kSlot = kSlotPage + 0x100;
    // NtProtectVirtualMemory(ProcessHandle, *BaseAddress, *Size, NewProtect,
    // *OldProtect): the two in/out pointers in rdx/r8, the old-protect
    // pointer on the stack. Its own base/size read is still the 8-byte shape -
    // that width is a deferred D1 item, out of this change's scope - so the
    // fixture lays the two slots out at the width the handler actually reads.
    syscalls::SyscallFrame frame{};
    frame.number = 0x50;
    frame.rsp = kSlotPage + 0x800;
    frame.rdx = kSlot;
    frame.r8 = kSlot + 8;
    write_u64(kSlot, kTarget);
    write_u64(kSlot + 8, 0x1000);
    write_u64(frame.rsp + 0x28, kSlot + 0x10);
    write_u64(kSlot + 0x10, 0);

    const auto perms_of = [this](const std::uint64_t address) {
        uc_mem_region* regions = nullptr;
        std::uint32_t count = 0;
        std::uint32_t perms = 0;
        if (uc_mem_regions(raw_, &regions, &count) == UC_ERR_OK) {
            for (std::uint32_t i = 0; i < count; ++i) {
                if (regions[i].begin <= address && address <= regions[i].end) {
                    perms = regions[i].perms;
                    break;
                }
            }
            uc_free(regions);
        }
        return perms;
    };

    // Read-write: the query answers writable AND unicorn keeps the write bit
    // (there is no first-write handler for engine pages).
    frame.r9 = engine::kPageReadwrite;
    ASSERT_EQ(engine::dispatch_one_syscall(&state_, raw_, frame).status, syscalls::kStatusSuccess);
    EXPECT_EQ(ledger_->writable_protection_at(kTarget + 0x10), engine::kPageReadwrite);
    EXPECT_EQ(perms_of(kTarget) & UC_PROT_WRITE, UC_PROT_WRITE);

    // Read-only: both the query and unicorn agree the page is not writable.
    frame.r9 = engine::kPageReadonly;
    ASSERT_EQ(engine::dispatch_one_syscall(&state_, raw_, frame).status, syscalls::kStatusSuccess);
    EXPECT_EQ(ledger_->writable_protection_at(kTarget + 0x10), 0u);
    EXPECT_EQ(perms_of(kTarget) & UC_PROT_WRITE, 0u);
}

// --- engine registration does not join the tracked half ---------------------

TEST_F(X86HeapLedgerTest, EngineRegionStaysOutOfDumpAndWriterAttribution)
{
    open_engine(UC_MODE_32);
    // The engine range never appears among the tracked regions the dump
    // enumerates, and its writer verdict is never "sample code".
    EXPECT_EQ(ledger_->region_count(), 0u);
    EXPECT_FALSE(ledger_->tracks_writable(kProcSlot));
    EXPECT_FALSE(ledger_->writer_is_sample_code(kProcSlot));
    EXPECT_TRUE(ledger_->dirty_region_indices().empty());
    // No first-touch write joins the ledger from the engine range.
    ledger_->on_write(kProcSlot, 4);
    EXPECT_TRUE(ledger_->dirty_region_indices().empty());
}

TEST_F(X86HeapLedgerTest, AdjacentDirtyRegionDumpIsIdenticalWithAndWithoutEngineRecord)
{
    open_engine(UC_MODE_32);
    // The guest allocation band starts exactly where the engine range ends
    // (0x08021000): a dirty tracked region there is the closest possible
    // neighbour. Its dump file/manifest must be byte-identical whether or not
    // the engine record is registered, proving the engine range is not merged
    // into the export.
    constexpr std::uint64_t kDirty = 0x08021000;
    ASSERT_EQ(uc_mem_map(raw_, kDirty, 0x3000, UC_PROT_ALL), UC_ERR_OK);
    const std::vector<std::uint8_t> payload(0x3000, 0x5A);
    ASSERT_EQ(uc_mem_write(raw_, kDirty, payload.data(), payload.size()), UC_ERR_OK);

    const auto dump = [this](const bool with_engine_record) {
        std::vector<RegionRecord> regions{
            RegionRecord{kDirty, 0x3000, engine::kPageReadwrite, engine::kMemPrivate}};
        engine::MemWriteLedger ledger{regions};
        if (with_engine_record) {
            ledger.add_engine_region(kSehBase, kSehBytes, engine::kPageExecuteReadwrite);
        }
        ledger.on_write(kDirty + 0x100, 4);
        const auto dir = testing::TempDir() +
                         (with_engine_record ? "x86_heap_dump_engine" : "x86_heap_dump_plain");
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        EXPECT_TRUE(engine::write_dump(dir, ledger, raw_));
        std::ifstream manifest(dir + "/manifest.txt");
        const std::string text((std::istreambuf_iterator<char>(manifest)),
                               std::istreambuf_iterator<char>());
        return text;
    };

    const auto with_engine = dump(true);
    const auto without_engine = dump(false);
    EXPECT_EQ(with_engine, without_engine);
    // One line only: the dirty guest region. The engine range contributed no
    // span (it has no dirty page and is not a tracked region).
    EXPECT_EQ(std::count(with_engine.begin(), with_engine.end(), '\n'), 1);
    EXPECT_EQ(with_engine.find("0000000008000000"), std::string::npos);
}

// --- attribution map carries the engine origin ------------------------------

TEST(X86SehAttribution, EngineRangeAnswersCommittedWithEngineOrigin)
{
    std::vector<mem_region::ModuleImage> no_images{};
    std::vector<RegionRecord> no_regions{};
    mem_region::MemRegionMap map{no_images, no_regions};
    map.register_engine_region(kSehBase, kSehBytes, engine::kPageExecuteReadwrite,
                               engine::kMemPrivate);

    const auto attribution = map.query(kProcSlot);
    ASSERT_TRUE(attribution.has_value());
    EXPECT_EQ(attribution->kind, mem_region::AttributionKind::kRegion);
    EXPECT_TRUE(attribution->engine_origin);
    EXPECT_FALSE(attribution->runtime_registered); // not sample territory
    EXPECT_EQ(attribution->protection, engine::kPageExecuteReadwrite);
    EXPECT_EQ(attribution->type, engine::kMemPrivate);
    // A protection flip carves the record but keeps origin and engine flag.
    map.apply_protection(kProcSlot & ~0xFFFull, 0x1000, engine::kPageReadonly);
    const auto carved = map.query(kProcSlot);
    ASSERT_TRUE(carved.has_value());
    EXPECT_EQ(carved->engine_origin, true);
    EXPECT_EQ(carved->protection, engine::kPageReadonly);
    EXPECT_EQ(carved->origin, attribution->origin);
}

} // namespace
